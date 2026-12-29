# AgentTree unification and epsilon send design interview, 2026-12-26

Primary verbatim record of the owner-led design interview (`[D3]`) covering
collapsing Chief of Staff, swarms, and free-floating sessions into one unified
`AgentTree` primitive, replacing role-split send commands with `epsilon send`,
and bounding deprecation-warning CLI aliases during migration.

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: AgentTree unification and `epsilon send` design interview (2026-12-26).

## Decisions

### D86. Unify CoS, swarms, and free sessions into one AgentTree primitive

Owner answer (verbatim):

> I think I wanna send out an agent to work on simplification... we have a bunch of stuff with COS, normal agents etc and they could all just be parts of the agent tree like there is no reason for them to be special concepts likewise with the root COS and the free floating free sessions all of these things are essnetially the same everything is an agent tree and that should be our one primitive for agents

Reading (interviewer note, non-owner text): Owner approved Proposed ADR 0028: collapse Root CoS, Project CoS, Swarm Coordinator, Swarm Worker, and Free-Floating Session into one `AgentNode` / `AgentTree` primitive (`AgentId == ScopeId`, lazy `BoardBinding`, `PrivacyBoundary`, monotonic boundary/policy narrowing, private outside-repo `MEMORY.md`, strictly identity-based owner `Approval` lock `[D68]`/`[D70]`, `ScopeSyncLog` + `ActiveWriterLease` replication), superseding ADR 0014's three-tier split while preserving `[D45]`, `[D56]`, `[D57]`, `[D58]`, and refining ADRs 0007, 0019, 0020, 0021, and 0025.

### D87. Unified epsilon send CLI with clean tree-path syntax and sync-by-default replies

Owner answer (verbatim):

> the cos command is quite nice but maybe just an epsilon send with a nice syntax

Reading (interviewer note, non-owner text): Owner approved `epsilon send <TARGET> [MESSAGE...]` with `/` tree-path addressing (`/` for root, `/<project>`, `/<project>/<node>/<child>`, relative `..`, `./<child>`, `@<sibling>`, `id:<id>`) and sync reply by default with `--no-wait` (matching `epsilon cos ask`).

### D88. Bounded deprecation-warning CLI aliases during migration

Owner selection: Option 1 (keep thin deprecation-warning `epsilon cos` / `swarm` / `session` aliases through PR 7, then purge cleanly in PR 7) alongside approval of ADR 0028 and sync-by-default `epsilon send`.

Reading (interviewer note, non-owner text): Owner approved keeping thin deprecation-warning aliases for `epsilon cos`, `epsilon swarm`, and `epsilon session` through the ADR 0028 migration PRs and purging them cleanly in the final Phase 2 cleanup PR.
