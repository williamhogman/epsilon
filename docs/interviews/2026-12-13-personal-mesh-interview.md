# Personal multi-project mesh design interview, 2026-12-13

Primary verbatim record of the owner-led personal multi-project, multi-node
mesh design interview (`[D3]`) covering single personal installations across
multiple machines (`laptop`, `dev-server`, `home-server`, `ephemeral-vm`),
per-node `iroh` identity, delegated ephemeral enrollment, fail-closed inbound
dispatch policies, cross-node project slug linking, phased approval flows, and
swarm-first unified UX with best-effort cross-node token budgets (`[D59]`
generic open-source framing).

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: Personal mesh design interview (2026-12-13).

## Decisions

### D66. Single personal installation, per-node iroh identity, multi-project scope, and cloud-to-laptop dispatch

Owner answer (verbatim):

> one person will probabl have one epsilon installation... but they should be able to run multiple coding projects from it
>
> I think a node should have an iroh key ... I still want agents on those ocmputers
>
> I think long-term a cloud agent should be able to tell an agent on my laptop to do something

Reading (interviewer note, non-owner text): One person runs one personal `epsilon` installation spanning multiple coding projects across personal nodes (such as a `laptop`, `dev-server`, `home-server`, and `ephemeral-vm`). Each node holds one persistent Ed25519 `iroh` identity multiplexed across mesh control and scoped project swarms, and remote cloud or `dev-server` agents can dispatch tasks to local agents on a `laptop` under fail-closed authorization.

### D67. Personal Mesh Root CA and opt-in delegated ephemeral enrollment flag

Owner answer (verbatim):

> 1. maybe a flag for who gets to enrol?

Reading (interviewer note, non-owner text): Anchor trust in a Personal Mesh Root CA on the primary owner device and gate delegated enrollment behind an explicit opt-in flag (`--can-enroll-ephemeral`, default `false`) so only authorized `dev-server` nodes can mint short-lived, project-scoped certificates for `ephemeral-vm` workers offline, with cascading revocation.

### D68. Fail-closed receiver-side laptop inbound execution policy (off | ask | auto)

Owner answer (verbatim):

> 2. I gueess auto or ask

Reading (interviewer note, non-owner text): Enforce a local-only, mesh-immutable receiver-side inbound execution policy (`off` | `ask` | `auto`) on receiving nodes such as a `laptop`. Unknown callers fail closed (`off`), trusted `dev-server` peers default to `ask` with opt-in per-project `auto` only inside isolated git worktrees or forks, and `ephemeral-vm` peers stay blocked from `auto`. Once a dispatch is admitted, existing `[D20]` yolo `bash` semantics remain intact.

### D69. Agent-assisted cross-node ProjectSlug selection and normalized git remote auto-linking

Owner answer (verbatim):

> 3. maybe a process where the agent can decide on a slug

Reading (interviewer note, non-owner text): Link the same repository across nodes via normalized canonical git remotes and an agent-assisted `ProjectSlug` selection flow, failing closed on slug collisions rather than silently merging unrelated repositories.

### D70. Local approvals in Wave 5c, owner-signed mobile approvals in Wave 5e

Owner answer (verbatim):

> 4. wave5e

Reading (interviewer note, non-owner text): Ship local interactive `ask` approvals first (Wave 5c) and add owner-signed, zero-knowledge remote mobile approvals bound to the dispatch digest and target peer in Wave 5e.

### D71. Swarm-first unified UX and best-effort per-machine cross-node token budgets

Owner answer (verbatim):

> 5a. I think swarms should be our focus 5b best effort
>
> I think solo will be a small usecase but I guess it is worthwhile I think a user will have only one setup

Reading (interviewer note, non-owner text): Center the single personal setup and unified Mesh Gateway UX (`epsilon web` and `epsilon tui`) on multi-project swarms while keeping solo sessions supported as a lightweight secondary flow with lossless Solo-to-Swarm promotion. Enforce hard fail-closed token budgets locally per machine with best-effort cross-node spend synchronization.

### D72. Nested UI agent swarm, minimalist Light/Dark consumer-grade WebUI, and on-demand diagnostics

Owner answer (verbatim):

> ask it to use nested agents to define more of the UI I think we should have clear diagnostic UI where needed but should focus on best in class things for the different things this needs a massive agent swarm of UI work and then sub agents to that UI agent thing to build out the UI it should be as simple as Lovable and inspired by its design and have light mode dark mode it needs to be amazing but hide complexity by default

Reading (interviewer note, non-owner text): Use a nested hierarchical agent swarm (`coordinator -> ui-director -> specialist sub-agents`, ADR 0014) to overhaul `epsilon-web-ui` and `epsilon-web` into a calm, minimalist consumer-grade interface with first-class Light Mode and Dark Mode that hides technical complexity by default while surfacing a clear on-demand Diagnostics view when troubleshooting. All code, CSS, and UI copy remain 100% generic open-source with zero third-party trademarks (`[D59]`).
