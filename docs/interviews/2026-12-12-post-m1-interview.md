# Post-Milestone 1 design interview, 2026-12-12

Primary verbatim record of the owner-led post-Milestone 1 design interview
(`[D3]`) covering distributed cross-server transport, swarm security,
multi-provider OpenAI Responses API support, hierarchical agent trees, WASM
WebUI, persistent User Agent placement and role, and first-class Project
boundaries.

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: William Rudenmalm. Source: Swarm board design discussions (#39, #44, #46, #50, #60).

## Decisions

### D39. Cross-server bus relay and safety

Owner answer (verbatim, board #39):

> 1. public relay but needs safety

Reading (interviewer note, non-owner text): Cross-server swarm bus connectivity may traverse public relays for reachability, provided strict authentication and end-to-end encryption guard all relayed traffic (detailed in `[D50]`).

### D40. Offline multi-master and rendezvous server

Owner answer (verbatim, board #39):

> 2. offline multi-master could we build a lovable proejct that holds a redezvous server of some kind?

Reading (interviewer note, non-owner text): Distributed swarms operate in an offline-capable multi-master model paired with a lightweight Lovable-hosted rendezvous server (scoped further in `[D49]` and `[D52]`).

### D41. Automatic peer bootstrapping and server acquisition

Owner answer (verbatim, board #39):

> 3. bootstrapping should be automatic with the vision of the agent swarm acquiring servers itself when needed

Reading (interviewer note, non-owner text): Peer bootstrapping is automatic, with long-term support for autonomous server acquisition governed by explicit owner spend/instance caps (`[D8]`, `[D50]`, `[D53]`).

### D42. Always-compiled iroh bus

Owner answer (verbatim, board #39):

> 4. always

Reading (interviewer note, non-owner text): The `iroh`-based cross-server bus is compiled in unconditionally rather than gated behind an optional Cargo feature flag.

### D43. Layered transport abstraction alongside epsilon ssh

Owner answer (verbatim, board #39):

> 5. we should have a layered abstraction

Reading (interviewer note, non-owner text): Introduce a layered `BusTransport` abstraction so local Unix sockets, `epsilon ssh`, and `iroh` P2P/relay transports share clean seams without replacing `epsilon ssh`.

### D44. In-place daemon self-upgrade priority

Owner answer (verbatim, board #39):

> 6. not massively high

Reading (interviewer note, non-owner text): In-place daemon self-upgrade is low priority and deferred behind higher-priority post-Milestone 1 waves (`[D54]`).

### D45. Hierarchical agent tree with UI

Owner answer (verbatim, board #39):

> 7. yes with UI

Reading (interviewer note, non-owner text): Swarms support hierarchical parent/child agent trees exposed directly in the UI.

### D46. Multi-provider override of Gemini-only constraint

Owner answer (verbatim, board #39):

> 8. override of Geminnii only

Reading (interviewer note, non-owner text): Overrides the Gemini-only constraint of `[D5]` so `epsilon` supports multiple model providers behind `ModelClient` (starting with `epsilon-openai` in `[D48]`, while keeping `gemini-4-neon` as the global default per `[D51]`).

### D47. Defer naive daemon-local @epsilon concierge

Owner answer (verbatim, board #44):

> I guess the thing with @epsilon is that it has to run somewhere so if we have a distributed swarm it is confusing

Reading (interviewer note, non-owner text): Initially deferred a naive single-daemon `@epsilon` concierge until distributed placement was designed; later resolved by the pinned persistent User Agent design in `[D56]` and `[D57]`.

### D48. Native OpenAI Responses API and Persistent mode for gpt-6.3-astra

Owner answer (verbatim, board #44):

> Native OpenAI Responses API + Persistent mode from day one (also exposing long-horizon background Responses API polling/resume alongside normal SSE streaming). Cost: adds async response-ID polling/resume state to epsilon-openai.

Reading (interviewer note, non-owner text): `crates/epsilon-openai` targeting `/v1/responses`, `OPENAI_API_KEY` + optional `OPENAI_BASE_URL`, `gpt-6.3-astra`, `ThinkingLevel::Max` alongside `XHigh`, omit `reasoning.effort` in Persistent mode, persisted background response-ID polling/resume, routed behind `ModelClient`.

### D49. Lightweight Lovable-hosted rendezvous and no-terminal owner access

Owner answer (verbatim, board #44):

> I don't think everything has to reach that server maybe just a way for the swarm to reach each other and hole bunch of have me access when there is no terminal

Reading (interviewer note, non-owner text): Lightweight rendezvous for peer discovery/hole-punching + no-terminal owner portal; internal swarm traffic flows P2P over `iroh` QUIC with signed causal/CRDT offline sync.

### D50. Zero-trust swarm CA, join certs, and budgeted ComputeProvider seam

Owner answer (verbatim, board #44):

> (Recommended) Zero-trust swarm CA + capability-scoped join certs + budgeted ComputeProvider seam: each swarm holds an Ed25519 root keypair; all iroh peers authenticate via TLS 1.3 mTLS + short-lived role-scoped join certs (zero unauthenticated traffic accepted on public relays, all payloads E2E encrypted), and automatic server acquisition sits behind a ComputeProvider trait with an owner-authorized spend/instance budget cap (failing closed above cap per [D8]). Cost: clean Ed25519 cert layer + explicit spend-cap guardrails.

### D51. Default model, OpenAI auth, and native web search

Owner answer (verbatim, board #46):

> (Recommended) Keep gemini-4-neon as global default; gpt-6.3-astra opt-in via /model, --model, or EPSILON_MODEL; API-key auth (OPENAI_API_KEY + optional OPENAI_BASE_URL) and wire OpenAI native web_search alongside Gemini google_search. Cost: zero surprise model switches; fastest path to ship.

### D52. Zero-knowledge browser E2E encryption for Lovable rendezvous and portal

Owner answer (verbatim, board #46):

> (Recommended) Zero-knowledge browser E2E encryption: Lovable backend only stores/relays encrypted envelopes + peer rendezvous directory; your phone/browser holds the swarm key (or passkey-derived key) to decrypt & post. Cost: Lovable server cannot index plaintext or send plaintext push previews, but even a compromised rendezvous server sees zero repo/chat content.

### D53. Defer first real ComputeProvider cloud adapter and remote bootstrap

Owner answer (verbatim, board #46):

> no good ideas yet hard to install ourselves to such a server let's discuss in more detail

Reading (interviewer note, non-owner text): Keep concrete cloud adapter and remote self-install bootstrap Open as `[Q-COMPUTE-PROVIDER]`; `ComputeProvider` stays provider-agnostic/mock-only until decided.

### D54. Post-Milestone 1 wave execution priority order

Owner answer (verbatim, board #46):

> (Recommended) 1) Slice 3b (Gemini search/cache/files wiring) + epsilon-openai (gpt-6.3-astra + Persistent mode) -> 2) Hierarchical agent tree + TUI -> 3) Layered BusTransport + iroh + swarm CA + offline multi-master sync -> 4) Lovable rendezvous + ComputeProvider. Cost: gets you daily-driver web search + Astra + agent tree fastest while bus ADRs solidify.

### D55. Rust/WASM WebUI subcommand alternative to TUI

Owner directive (verbatim, board #50):

> also submit that we want it to build a webui in wasm and have that as a subcommand and alternative to the TUI

Reading (interviewer note, non-owner text): `epsilon web` thin RPC client reusing `epsilon-proto` in WASM, fail-closed `127.0.0.1` + per-launch capability token + `Origin` CSWSH protection, sharing transport & E2E crypto abstraction with `[D49]`/`[D52]`.

### D56. Persistent User Agent placement

Owner answer (verbatim, board #60, closes `[Q-CONCIERGE-PLACEMENT]`):

> I wanna ideaate a bit more about how a user agent could work in a setting like this... like the user agent has to be persistent and live somewhere and be ressurrected by the swarm somehow possibly or just I pick a server to spawn it on and it lives there
>
> I think pinned home makes sense.

Reading (interviewer note, non-owner text): `Pinned(server_id)` default home with replicated JSONL session tree + monotonic `epoch` fence + 1-command migration; optional `FailoverPool` cleanly additive later.

### D57. User Agent role and strict two-tool CLI model

Owner answer (verbatim, board #60):

> I think a user agent would need to essentially allow me to answer questions and to sort of meta discuss with my other agents
>
> 1. I guess that it shouldn't have bash then or we just prompt it that it should just use epsilon commands
>
> keep bash but use epsilon cli

Reading (interviewer note, non-owner text): Preserves narrow `[D10]` 2-tool core (`bash` + `view_image`) in isolated `~/.epsilon/user-agent/` prompted to use `epsilon` CLI.

### D58. First-class Project separation boundary

Owner directive (verbatim, board #60):

> and there should probably be a notion of project as well or like some kind of separation of agents

Reading (interviewer note, non-owner text): 3-layer domain model: Personal Mesh -> User Agent + Projects (repo/workspace, MCPs/skills, model defaults, spend/compute budget cap, `project:<slug>`-scoped `iroh` join certs) -> Swarms / Hierarchical Agent Trees.

### D59. Public-repo cleanliness

Owner answer (verbatim, board #68):

> I think I can make epsilon a public repo in williamhogman/ later
>
> 2. williamhogman/ but we cannot have specific stuff to lovable/me in there

Reading (interviewer note, non-owner text): Keep all code, defaults, and generic docs 100% generic with zero hardcoded personal paths, personal emails, or company-specific names; hosted rendezvous service URLs, cloud projects, and user-configured Nix/GCP VM templates are configured outside the repo; maintain a pre-public-release scrub checklist before publishing.

### D60. Nix flake packaging and configurable GCP plus Nix VM bootstrap

Owner answer (verbatim, board #68, closes `[Q-COMPUTE-PROVIDER]`):

> 2. maybe we assume nix and maybe epsilon itself can be a flake? can we bootstrap nix?
>
> 1. gcp with nix from my template. I guess that is configurable since I don't wanna expose my nix config
>
> 3. either that or we tell the LLM how to d it
>
> hope is to have one VM and we seldomly provision

Reading (interviewer note, non-owner text): Export `epsilon` from `flake.nix` as `packages.<system>.default` plus an optional NixOS module/app; support Nix-first bootstrapping and a GCP `ComputeProvider` adapter driven by a user-configured private Nix/GCP template, paired with CLI primitives and declarative `SKILL.md` (ADR 0006) for infrequent single-VM provisioning.

### D61. Transport-layered file transfer and git-sync facility

Owner answer (verbatim, board #68):

> 1. we need a send file mechanism that can either use SSH to send file or the normal (GPRC/proto sockets) yeah maybe I actually have one in my nixos-config repo ~/code/sobel.io/ also there is a nix angle to this.
>
> 3. maybe but we still need to autonomously be able to push but good idea for a file transfer / similar facility maybe a git wrapper thing for this?

Reading (interviewer note, non-owner text): Add a first-class chunked/streamed file-transfer facility layered over all transports (local Unix socket, `epsilon ssh`, and `iroh` QUIC `[D43]`) plus a peer-to-peer git-sync wrapper helper while preserving normal autonomous `git push` to remotes.

### D62. Token-first spend caps and deferred optional LLM gateway

Owner answer (verbatim, board #68):

> 4. yup but that's more important on tokens... hope is to have one VM and we seldomly provision
>
> optional LLM maybe later or some kind of gateway I dunno

Reading (interviewer note, non-owner text): Prioritize hard, fail-closed token and API spend budgets per Project/Swarm/Session (`[D8]`, `[D58]`) ahead of VM autoscaling; treat an optional `iroh`-based LLM gateway/proxy as a future extension.

### D63. Graceful daemon drain and clean in-place upgrade (2026-12-13)

Owner directive (verbatim, refining `[D44]`):

> let's do this when the time is right and make sure we never have to do an unclean exit anymore

Reading (interviewer note, non-owner text): Promote graceful daemon drain (`epsilon daemon stop --drain`) and clean in-place upgrade (`epsilon daemon upgrade`) alongside Wave 1 and Harness P0 self-healing so after one final manual bounce onto the upgraded binary, daemon upgrades drain in-flight turns and background tasks cleanly, hand off the daemon socket to the new binary, verify readiness, and revive pending work without unclean exits or orphaned processes.

### D64. Lean risk-tiered operating model and in-place upgrade (2026-12-13)

Owner directive (verbatim, refining `[D3]` and board #151):

> 1. Change the operating model to ot need all these cherkers and stuff all the time
> 2. start the inplace upgrade

Reading (interviewer note, non-owner text): Retire separate Checker and Confirm Checker sessions and 3-lens Quorum (superseded by ADR 0015). Routine slices run Maker -> Coordinator merge (`tools/verify full`); high-risk slices (concurrency/locking, security/auth/crypto, wire protocols, core state-machine invariants, and standalone protected-set edits) add one fresh-context Correctness Reviewer with at most one fix round.

### D65. Codex Desktop-caliber WebUI craft and UX (2026-12-13)

Owner directive (verbatim, refining `[D55]` and board #17):

> I think we need to get a webui that is as good as Codex's desktop UI and feels similar with an equally high amount of quality and very good webdessign

Reading (interviewer note, non-owner text): Elevate `epsilon web` (`epsilon-web-ui` Rust/WASM and `epsilon-web` assets/server) to Codex Desktop-caliber visual craft, spatial layout (collapsible sidebar, spacious transcript workspace, collapsible Board/Tree/Tasks inspector drawer), safe rich Markdown and collapsible reasoning/`bash`/image cards, slash-command autocomplete, `Cmd/Ctrl+K` quick switcher, and keyboard ergonomics while staying 100% offline-capable, fail-closed, XSS-safe, and `[D59]` open-source clean.
