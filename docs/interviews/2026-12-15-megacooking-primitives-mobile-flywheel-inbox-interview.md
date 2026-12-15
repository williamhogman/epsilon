# First-principles primitives, mobile companion, flywheel, and inbox design interview, 2026-12-15

Primary verbatim record of the owner-led design interview (`[D3]`) covering
first-principles agent primitives (universal skill-booting for agents and
subagents, orthogonal pinning, unified Scope Tree, Workspace as a variable,
one unified Board, and persistence ideation), a tiny Swift + Rust mobile
companion app, activating the self-reflection improvement flywheel, and
Attention Inboxes with Chief of Staff agents (`[D59]` generic open-source
framing).

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: Megacooking primitives, mobile companion, flywheel, and inbox design interview (2026-12-15).

## Decisions

### D80. First-principles primitives: skill-booting for agents and subagents, orthogonal pinning, unified scope tree, workspace variable, one unified Board, and persistence ideation

Owner answer (verbatim):

> Another thing we really need to give the user agent thign a little love it needs to be able to work exactly like this or like I need something where I can converse and that thing can read and work with the coordinator
>
> also the user agent feels a bit hacky as it is rightn ow there should probably be a good primitive for these maybe booting agents into skills or  something I dunno but really good... We need do a crazy amount of thinking around first principles etc etc and make it good
>
> 1. I think that makes sense also there should be a way to skill boot subagents / seems like a common syntax albeit hard to explain
>
> 2. Pinning separate from skillbooting
>
> 3. yup
>
> 4. seems  like a good idea to pin in our case
>
> Regarding scope maybe scope should be more of a tree where some nodes are agents some are proejcts and so on and so forth
>
> I like the workspace as a variable
>
> 4. persistence could be better I think maybe we can make a swarm plus coordinator to ideate and come up with a good solution following our values.
>
> 5. subscriptions make sense but maybe we should have one thing called the board that does everything

Reading (interviewer note, non-owner text): Re-examine the long-lived user-facing agent from first principles around five orthogonal primitives: (1) a unified Scope Tree spanning Mesh/Project/Swarm/Agent nodes, (2) universal `--skill` booting shared across top-level agents and nested subagents strictly separated from pinning/persistence, (3) Workspace as an independent variable (`none | isolated | inherit | worktree | fork`), (4) one unified causal Board that handles messages, Cards, events, and declarative subscriptions, and (5) a read-only ideation swarm exploring Persistence designs under `Correctness > Verifiability > Simplicity` (`[D4]`) before drafting ADR 0021.

### D81. Tiny Swift and Rust mobile companion app

Owner answer (verbatim):

> Fire up some megacooking subswarms around mobile app making a very nice tiny tiny mobile app for this with swift + rust

Reading (interviewer note, non-owner text): Build a minimal native SwiftUI + Rust FFI (`crates/epsilon-mobile-ffi` + `mobile/ios/`) mobile companion focused on three jobs: Attention Inbox (`[D78]` Cards and `[D70]` Ed25519 owner-signed approvals), Chief of Staff outcome-first chat (`[D77]`), and glanceable Swarm Pulse, with zero duplicated crypto in Swift and 100% generic open-source framing (`[D59]`).

### D82. Active self-reflection improvement flywheel

Owner answer (verbatim):

> some things around getting our agent to start actively self reflecting to get the improvement fly wheel going

Reading (interviewer note, non-owner text): Activate and harden the `[D79]` self-reflection flywheel with historical transcript auditing, per-defect deduplication/cooldown, post-fix outcome/recurrence verification (`[D4]`), recurring zero-token-gated scheduled cross-session synthesis (cadence `"TBD, measure first"`), and `epsilon telemetry status`, enabling `reflection_policy: on_anomaly` across active projects.

### D83. Attention Inboxes and Chief of Staff agents as universal replacement

Owner answer (verbatim):

> Some more work around attention inboxes looking at how people are doing these things inboxes and CoS agents being the replacement for a bunch of stuff

Reading (interviewer note, non-owner text): Research calm triage inboxes and Chief-of-Staff agent patterns to replace fragmented dashboards, terminal tabs, and notification clutter with a keyboard-first Attention Inbox + built-in user-overridable `skills/chief-of-staff/SKILL.md`, bird's-eye `epsilon status`, global `--node` read routing, and non-impersonating provenance.

### D84. Design-thinking subagent pipeline for layered, orthogonal, simpler, and more complete architecture

Owner answer (verbatim):

> also dispatch a design thinking subagent which will dispatch an ideator which  then triggers checks on those agents basically allowing us look at how we keep the design layered an orthagonal looking for deviations from it and ways to make the design simpler and mroe complete at the same time

Reading (interviewer note, non-owner text): Dispatch a design-thinking subagent that orchestrates an ideator and subsequent checking agents to audit adherence to the layered, orthogonal architecture (`[D74]`), surface deviations, and identify opportunities to make the design simultaneously simpler and more complete under `Correctness > Verifiability > Simplicity` (`[D4]`).

### D85. Approve pre-ADR 0021 hotfixes, Hardened Option 3, five-primitive unification, and OPP-01..OPP-13 via two-layer swarm

Owner answer (verbatim):

> Yup like all of it let's dispatch a two layer swarm for these things ensuring paralleism within each area

Reading (interviewer note, non-owner text): Approves the pre-ADR 0021 correctness hotfixes, Hardened Option 3 (`ScopeSyncLog`, monotonic active-writer lease, optional `--pin <node>` placement affinity) paired with the five-primitive unification, and the `OPP-01`..`OPP-13` layered orthogonality simplifications, executed via a two-layer nested swarm ensuring parallelism within each area.
