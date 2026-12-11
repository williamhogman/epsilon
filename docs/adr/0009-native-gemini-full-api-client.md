# ADR 0009: Native direct Gemini REST and SSE client

- Date: 2026-12-11
- Status: Accepted
- Decided by: Owner [D5], [D19], [D29], [D34]
- Related: [docs/north-star/07-swarms-and-gemini.md](../north-star/07-swarms-and-gemini.md), [ADR 0005](0005-per-user-daemon-rpc-and-ssh-transport.md)

## Context

`epsilon` targets Gemini only for now `[D5]` and aims to make maximum use of
Gemini's native APIs and features `[D29]` rather than flattening requests into
a lowest-common-denominator multi-provider abstraction. When running on remote
SSH VMs, autonomous agents must continue executing while the owner's laptop is
offline `[D19]`.

## Decision

Decided `[D5]` `[D19]` `[D29]` `[D34]`:

1. **Direct VM execution**: the daemon invokes Gemini APIs directly from the
   machine where it runs using local credentials (never proxied through an
   attached client).
2. **Native Gemini client**: build a dedicated Gemini REST/SSE client behind
   the `ModelClient` trait supporting both Gemini API key auth (AI Studio) and
   Vertex AI ADC/OAuth auth.
3. **Full native feature fidelity**: preserve raw Gemini thought signatures
   verbatim across multi-turn function calls, stream thought summaries, expose
   configurable thinking levels/budgets and mid-session `/model` switching,
   handle retries with exponential backoff and per-turn token/cost tracking,
   and structure request/response types directly around Gemini's native schema
   so context caching (`CachedContent`), File API multimodal uploads, native
   server-side tools (Search/URL context/Code Execution), and Interactions or
   Batch APIs layer in cleanly without translation loss.

## Consequences

- Zero abstraction tax between `epsilon` and Gemini's newest thinking,
  caching, and multimodal features (`PR-07`).
- Autonomous VM runs continue uninterrupted when the laptop sleeps.
- Every remote VM running `epsilon daemon` requires configured Gemini or
  Vertex AI credentials.
- Recorded SSE/JSON fixture playback behind `ModelClient` enables deterministic
  provider testing without live API spend `[D6]` `[D8]`.

## Alternatives considered

- OpenAI-compatible compatibility shim: drops native Gemini thought signatures,
  explicit `CachedContent`, File API, and Vertex AI features.
- Proxying Gemini calls back through the local SSH client: avoids placing keys
  on remote VMs, but halts autonomous runs whenever the laptop disconnects.
