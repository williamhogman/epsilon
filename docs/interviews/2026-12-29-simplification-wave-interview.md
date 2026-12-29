# Simplification wave portfolio design interview, 2026-12-29

Primary verbatim record of the owner-led design decision (`[D3]`) greenlighting
the post-`AgentTree` simplification portfolio (Waves 0 through 2), including
relaxing `[D29]` to retire explicit `epsilon cache` and `epsilon file` CLI/RPC
plumbing in favor of implicit prefix caching, `view_image`, and provider-neutral
`--tool <NAME>` CLI flags.

Rules for this file:

- Append-only. Never rewrite or delete an answer.
- Record every selected option by its label and description as shown to the
  owner, and quote free-text answers verbatim, typos included.
- Any `Reading:` note is the interviewer's, not the owner's.

Owner: Project owner. Source: Simplification stream research kickoff and Wave 0..2 portfolio sign-off (2026-12-29).

## Research kickoff prompt

Owner direction (verbatim):

> wonderful we should also send out a few agents in the stream looking at similar simplifications like we have done for send that seems like a good pattern

## Decisions

### D92. Simplification portfolio O1-O7 and `[D29]` provider-leak relaxation

Owner selection: Approved all seven recommended portfolio calls (O1 through O7):
- **O1**: Unify onto `epsilon inbox` + visible `epsilon pair` (12 visible top-level CLI verbs with bounded `[D88]` deprecation aliases suppressed under `--json`, preserving `PR-08`).
- **O2**: Park held `[Q-BOARD-TAIL-CAUSAL-FRAME]` and `[Q-INBOX-ORDERED-WAKES]` as structurally superseded by unified `ScopeSyncLog` + `board.read`.
- **O3**: Retire legacy `ALPN_RPC_PROXY` and `ALPN_DISPATCH` wire frames in favor of `/epsilon/rpc/1` (preserving local `mesh.gateway.proxy` and `[D43]` `epsilon ssh`).
- **O4**: Move reflection dedup, cooldown, outcome verification, synthesis, and calibration into `skills/self-reflect/SKILL.md` (preserving `[D79]`/`[D82]` and `epsilon status`) and retire `core/contrast.rs`.
- **O5**: Retire `bus.*` and Rendezvous `/v1` immediately while deferring Rendezvous `/v2` consolidation and `release.rs` until `#57` PWA unfreezes.
- **O6 (relaxes `[D29]`)**: Retire explicit `epsilon cache` and `epsilon file` CLI commands, the 18 `gemini.{cache,file}.*` and `models.{cache,files}.*` RPCs, and `epsilon-gemini` cache/file REST wrappers; replace `GeminiToolFlags` (`--google-search`, `--url-context`, `--code-execution`, `--cached-content`) with provider-neutral `--tool <NAME>` / `--no-tool <NAME>` flags while preserving native Gemini SSE streaming, thought signatures, usage metadata, retries (`PR-07`), and `epsilon models`.
- **O7**: Extract and trim `crates/epsilon-eval` out of `crates/epsilon-cli` and remove the 7-language outline lexer from `read.rs` while keeping minimal `epsilon read --hashline`.

Reading (interviewer note, non-owner text): Owner greenlit executing Waves 0 through 2 autonomously under `Correctness > Verifiability > Simplicity` (`[D4]`). Specifically, O6 relaxes `[D29]`'s explicit `CachedContent` and File API CLI/RPC surface so the CLI and daemon stay provider-neutral while native Gemini streaming, thought signatures, and server-side tools remain intact (`PR-07`).
