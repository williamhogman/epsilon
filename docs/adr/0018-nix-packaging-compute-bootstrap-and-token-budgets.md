# ADR 0018: Nix flake packaging, configurable VM bootstrap, and token-first budgets

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D59], [D60], [D62]
- Related: [ADR 0006](0006-skills-and-cli-bridged-mcp-extensibility.md), [ADR 0014](0014-projects-agent-tree-and-persistent-user-agent.md), [ADR 0016](0016-layered-iroh-bus-zero-trust-ca-and-sync.md), [docs/open-questions.md](../open-questions.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

`epsilon` aims to publish cleanly as a generic open-source repository `[D59]`
while supporting reproducible Nix deployment and infrequent single-VM
provisioning on user-chosen infrastructure (`[D41]` `[D60]`, closing
`[Q-COMPUTE-PROVIDER]`). Unbounded agent loops risk runaway API spend faster
than VM proliferation `[D8]` `[D62]`, so packaging, remote bootstrap, and spend
controls must stay strictly generic and fail-closed (`PR-08`, `[D4]`).

## Decision

Decided `[D59]` `[D60]` `[D62]`: keep the repository strictly generic for
public open-source release, package and bootstrap `epsilon` via Nix flake
outputs driven solely by user-local configuration, and enforce fail-closed
token-first spend budgets ahead of VM autoscaling:

1. **Open-source repo cleanliness (`[D59]`)**: forbid hardcoded personal paths,
   personal emails, hostnames, cloud project identifiers, or company-specific
   names across all code, defaults, examples, and generic docs. Hosted
   rendezvous URLs, cloud settings, and private Nix or GCP VM templates live
   strictly outside the repository, verified by a pre-public-release scrub
   checklist (proposed).
2. **Nix flake packaging and configurable VM bootstrap (`[D60]`)**: export
   `packages.<system>.default` and a generic `nixosModules.default` providing
   `services.epsilon` from `flake.nix` (proposed). The NixOS module reads
   runtime mode `0600` config and swarm join certs from paths outside
   `/nix/store`, never baking secrets into derivations (`PR-08`, proposed).
   Implement generic `nixos-anywhere` and optional GCP OS Login bootstrap
   behind the budgeted `ComputeProvider` seam (`[D50]`), driven strictly by
   user-configured `~/.epsilon/` settings and a declarative `SKILL.md`
   (ADR 0006) with fail-closed SSH flags (`BatchMode=yes`,
   `IdentitiesOnly=yes`, and `0600` key checks, proposed).
3. **Token-first fail-closed budgets and deferred gateway (`[D8]` `[D58]`
   `[D62]`)**: prioritize hard, fail-closed token and API spend budgets scoped
   per Project, Swarm, and Session ahead of automated VM scaling. Reject new
   model turns or server acquisitions once a configured cap is reached (`PR-08`,
   proposed). Defer any optional `iroh`-based LLM gateway or proxy as a future
   extension `[D62]`.

## Consequences

- Any user can deploy `epsilon` from `flake.nix` onto NixOS or a
  user-configured GCP VM without exposing private infrastructure templates in
  the public repository `[D59]` `[D60]`.
- Keeping secrets out of `/nix/store` and enforcing `BatchMode=yes`,
  `IdentitiesOnly=yes`, and `0600` permissions prevents credential leaks and
  interactive SSH hangs during bootstrap (`PR-08`, proposed).
- Token and API budgets enforce `[D8]` deterministically inside core seams
  (`PR-01`, proposed) where spend actually concentrates `[D62]`.
- Deferring VM autoscaling and an optional LLM gateway keeps Milestone 2 moving
  parts narrow under Simplicity `[D4]`.
- Default token caps, spend alert thresholds, and bootstrap timeouts are
  `"TBD, measure first"` (proposed).

## Alternatives considered

- Commit personal NixOS or GCP VM templates and rendezvous URLs into the repo:
  faster single-user setup, but violates public-repo cleanliness `[D59]`.
- Build multi-cloud VM autoscaling before token budgets: adds cloud adapter
  complexity while leaving the primary API spend risk unguarded `[D62]`.
- Bake daemon config or join certs into Nix store derivations: simpler module
  wiring, but exposes secrets in world-readable `/nix/store` `[D4]`.
- Mandate an `iroh` LLM proxy gateway on day one: centralizes API keys, but
  adds an extra network hop deferred by `[D62]`.
