# Glossary

Status: Draft v5 (2026-12-29). Canonical vocabulary for `epsilon`. Use these
terms with their exact meanings; do not coin synonyms.

- **Agent loop**: One turn cycle of projecting the active session branch to a
  configured `ModelClient` provider (Gemini or OpenAI), streaming
  text/thoughts/tool calls, executing `bash` or `view_image`, and appending
  entries to the JSONL tree (ADR 0004, ADR 0013).
- **AgentNode / AgentTree**: Single recursive agent primitive (`AgentId == ScopeId`,
  `parent_id`, `slug`, `session_id`) unifying Root Chief of Staff, Project Chief
  of Staff, Swarm Coordinator, Swarm Worker, and Free-Floating Session via
  orthogonal fields (`project`, `privacy`, `replication`, `single_voice`,
  `policy`, `workspace_mode`, `has_memory`, `boot_skills`, `board`,
  `disposition`, `pinned_node`, `lease_epoch`) `[D86]` (ADR 0028).
- **Attention Inbox**: Unified Layer-5 owner triage queue projected by
  `InboxProjection` into five priority tiers (`NeedsApproval`, `Questions`,
  `AlertsAndUpdates`, `Snoozed`, `Resolved`) across CLI, TUI, WebUI, and iOS
  companion `[D83]` (ADR 0021).
- **BoardBinding**: Optional lazy Board attachment on an `AgentNode` granting a
  shared causal Board and `@mention` wake-ups without a separate Swarm entity
  `[D86]` (ADR 0028).
- **Card**: First-class structured Board entry (`Question`, `Approval`,
  `Handoff`, `Review`, `Artifact`, `Alert`, or `Custom`) with lifecycle states,
  causal responses, and reactive wake-ups via `epsilon card` `[D78]` (ADR 0020,
  ADR 0021).
- **CardTriage**: Durable causal `ScopeSyncLog` operation recording user snooze
  and triage state on a Board `Card` with wake-on-activity across surfaces
  `[D83]` `[D85]` (ADR 0021).
- **Chief of Staff**: Persistent `AgentNode` configuration (Root or Project
  node with `chief-of-staff` boot skill, `single_voice`, and private outside-repo
  `MEMORY.md`) serving as the calm, outcome-first coordinator over subtrees and
  Attention Inbox cards using the narrow two-tool CLI model `[D56]` `[D57]`
  `[D83]` `[D86]` (ADR 0014, ADR 0021, ADR 0028).
- **Compaction node**: An append-only JSONL entry storing a summary checkpoint
  and boundary pointer so raw history stays lossless on disk `[D16]` (ADR 0004).
- **Core tool**: One of the two built-in LLM tools shipped by `epsilon`
  (`bash` and `view_image`) `[D17]` (ADR 0003).
- **Daemon**: The single per-user persistent `epsilon daemon` process listening
  on `~/.epsilon/daemon.sock` that owns sessions, tasks, schedules, swarms, and
  MCP connections `[D18]` `[D36]` (ADR 0005).
- **Deterministic replay**: Re-running a recorded or seeded session through fake
  LLM, clock, filesystem, process, bus, and workspace seams to obtain identical
  logs and final state `[D6]`.
- **Follow-up queue**: Messages submitted while an agent turn is active that
  wait until the current turn finishes cleanly before starting `[D14]` (ADR 0004).
- **Gate**: An executable check registered in `tools/gates.conf` with mode
  `off`, `observe`, or `enforce`.
- **Harness**: The `epsilon` daemon, CLI, `ratatui` TUI, WASM WebUI, iOS
  companion, Personal Mesh transport, session store, swarm coordinator, and
  multi-provider `ModelClient` adapters (Gemini and OpenAI) `[D1]` `[D46]`
  `[D55]` `[D66]` `[D81]` (ADR 0013, ADR 0017, ADR 0019).
- **Headless mode**: Non-interactive execution of `epsilon` for scripted runs,
  SSH stdio bridging, or autonomous worker loops `[D1]` `[D11]`.
- **InboxProjection**: Single canonical pure Layer-5 read projection in
  `epsilon-core` ranking Open Cards, receiver-validated approvals, snoozes, and
  `delegated_by` provenance identically across CLI, TUI, WebUI, and Mobile
  `[D83]` `[D84]` `[D85]` (ADR 0021).
- **MCP CLI bridge**: Daemon-managed persistent MCP server connections exposed
  to agents on demand via `epsilon mcp` subcommands inside `bash` `[D26]`
  `[D32]` (ADR 0006).
- **NoiseRouteMux**: Bidirectional multiplexed routing layer in
  `libs/mesh-wire` carrying end-to-end encrypted `Noise_IK` streams across
  Tier A blind relays without exposing plaintext RPCs or payloads `[D91]`
  (ADR 0029).
- **Personal Mesh**: Zero-trust multi-project, multi-node P2P overlay linking
  `OwnerDevice`, `DevServer`, and `EphemeralVm` nodes over `iroh` QUIC and
  mTLS certificates with receiver-side inbound policy `[D66]` `[D67]` `[D68]`
  (ADR 0019).
- **PrivacyBoundary**: Monotonic visibility tier inherited and strictly
  narrowed down an `AgentTree`, enforcing uniform anti-oracle `NOT_FOUND` on
  `Sealed` nodes across local and mesh reads `[D86]` (ADR 0028).
- **Project**: First-class isolation boundary (`ProjectSlug`,
  `~/.epsilon/projects/<slug>/`) monotonically inherited down an `AgentTree`
  to scope subtrees, memory, token budgets, and cross-node git remote
  auto-linking `[D58]` `[D69]` `[D86]` (ADR 0014, ADR 0019, ADR 0028).
- **Protected verification set**: Files that define or enforce correctness;
  never modified in the same commit as a change they judge.
- **Quorum**: Historical three-reviewer acceptance process from superseded
  ADR 0002, retired in favor of single-reviewer risk-tiered review `[D64]`
  (ADR 0015).
- **ReadOnlyProxyMethod**: Exhaustive protocol enum governing every RPC method
  permitted across `--node` mesh read routing and peer scoping so unscoped
  bypasses fail at compile time `[D84]` `[D85]` (ADR 0021).
- **Remote VM**: An SSH-accessible machine hosting an `epsilon daemon` reached
  via `epsilon ssh <host>` `[D11]` `[D31]` (ADR 0005).
- **RPC transport**: Sequenced newline-delimited JSON-RPC protocol over local
  Unix socket or SSH stdio bridge supporting reconnect replay `[D18]` (ADR 0005).
- **ScopeNode**: Recursive hierarchy node unified onto `AgentNode` (`AgentId == ScopeId`),
  owning an optional `ScopeSyncLog`, monotonically narrowed policy and privacy
  boundaries, private outside-repo `memory/MEMORY.md`, and workspace `[D80]`
  `[D85]` `[D86]` (ADR 0021, ADR 0028).
- **ScopeSyncLog**: Scope-generalized causal append-only sync substrate
  replicating `BoardEntry`, `SessionAppend`, content-addressed `MemoryWrite`,
  `CardTriage`, and `LeaseGrant` ops with offline convergence `[D40]` `[D80]`
  `[D85]` (ADR 0021).
- **Sealed Directory v2**: Blinded AEAD-sealed directory records in
  `libs/trustless-coord` carrying `SubtreePlacementHint` and
  `ActiveFocusPointer` for cross-device `AgentTree` routing while excluding
  `SEC-11` `Sealed` projects `[D91]` (ADR 0027, ADR 0028, ADR 0029).
- **Seam**: A Rust trait boundary separating pure core logic from real OS,
  clock, RNG, filesystem, process, workspace, MCP, `BusTransport`, or
  multi-provider `ModelClient` (Gemini/OpenAI) network I/O `[D6]` (ADR 0013,
  ADR 0016).
- **Self-Reflection**: Two-speed Board-native improvement flywheel pairing
  zero-token telemetry with gated post-session reflector subscriptions that
  propose `memory/MEMORY.md` updates or emit `NothingNotable` `[D79]` `[D82]`
  (ADR 0021).
- **Session tree**: Append-only intra-session JSONL file where every entry
  carries `id` and `parent_id`, named `branches` in CLI and UI (distinct from
  inter-agent `AgentTree`) for `/tree` branching and lossless history `[D15]`
  `[D86]` (ADR 0004, ADR 0028).
- **Skill**: A declarative `SKILL.md` directory whose metadata is injected into
  the system prompt and whose body is read on demand `[D25]` `[D28]` (ADR 0006).
- **Slice**: A narrowly scoped implementation change assigned to one Maker in an
  isolated git worktree `[D3]`.
- **SnapshotSlot**: Encrypted warm-start state slot paired with a signed causal
  `DeltaTail` on a Tier A blind relay so waking clients render recent state
  immediately while excluding `SEC-11` `Sealed` projects `[D91]` (ADR 0029).
- **Steer queue**: Urgent messages injected immediately after the currently
  running tool finishes, skipping remaining unstarted tool calls in that batch
  `[D14]` (ADR 0004).
- **Swarm**: A coordinated `AgentTree` subtree whose members share a
  `BoardBinding` durable JSONL Board, `@mention` wake-ups, and isolated
  worktrees `[D12]` `[D21]` `[D86]` (ADR 0007, ADR 0028).
- **Tier A blind relay**: Zero-trust coordinator substrate in
  `libs/trustless-coord` and `epsilon-coord` holding only opaque ciphertext,
  signed causal tails, blinded directory/push metadata, and availability-only
  `WebhookRelay` wake forwarding `[D89]` `[D91]` (ADR 0027, ADR 0029).
- **Tier B personal coordinator sidecar**: Opt-in user-operated sidecar or
  plugin strictly outside `libs/trustless-coord` providing operator conveniences
  such as X25519 forward-sealed webhooks, WoL/VM auto-wake, and device-aware
  push coalescing `[D91]` (ADR 0029).
- **Tree path**: Slash-delimited addressing syntax (`/` for root, `/<project>`,
  `/<project>/<node>/<child>`, relative `..`, `./<child>`, `@<sibling>`,
  `id:<id>`) used by `epsilon send` and `agent.*` commands `[D87]` (ADR 0028).
- **WorkspaceMode**: Five-value workspace isolation setting (`none`,
  `isolated`, `inherit`, `worktree`, `fork`) governing how a `ScopeNode` or
  `Agent` mounts repository files via `WorkspaceBackend` `[D80]` `[D85]`
  (ADR 0008, ADR 0021).
- **Yolo mode**: Unsandboxed, non-interactive `bash` execution relying on the
  host or VM boundary for isolation `[D20]` (ADR 0003).
