# ADR 0013: Multi-provider ModelClient routing and native OpenAI Responses API

- Date: 2026-12-13
- Status: Accepted
- Decided by: Owner [D46], [D48], [D51]
- Related: [ADR 0009](0009-native-gemini-full-api-client.md), [docs/north-star/04-architecture.md](../north-star/04-architecture.md), [docs/north-star/07-swarms-and-gemini.md](../north-star/07-swarms-and-gemini.md), [docs/interviews/2026-12-12-post-m1-interview.md](../interviews/2026-12-12-post-m1-interview.md)

## Context

`epsilon` initially constrained model support to Gemini only `[D5]`, invoking
Gemini directly from the daemon host with full native REST/SSE fidelity
(ADR 0009) and defaulting to `gemini-4-neon` `[D37]`. Post-Milestone 1 work
requires opting into OpenAI's `gpt-6.3-astra` and its long-horizon Persistent
mode alongside Gemini without losing Gemini's native API fidelity (`PR-07`),
breaking deterministic replay (`PR-01`, `[D6]`), or weakening fail-closed
configuration and framing (`PR-08`, `[D4]`).

## Decision

Decided `[D46]` `[D48]` `[D51]`: extend `epsilon`'s `ModelClient` architecture
to route across native provider crates by adding `epsilon-openai` for OpenAI's
native Responses API alongside `epsilon-gemini`, partially superseding only the
Gemini-only clause of `[D5]` while keeping `gemini-4-neon` as the global
default `[D37]` `[D51]` and keeping ADR 0009 `Accepted` for Gemini:

1. **Multi-provider routing and global default (`[D37]` `[D46]` `[D51]`)**:
   keep `gemini-4-neon` as the global default across sessions and swarms so
   existing workflows see zero surprise model switches. Make `gpt-6.3-astra`
   strictly opt-in via `/model`, `--model`, or `EPSILON_MODEL`. Dispatch behind
   `ModelClient` by selected model identifier so `epsilon-gemini` and
   `epsilon-openai` preserve native wire schemas without translation loss,
   failing closed when the selected provider lacks valid credentials
   (proposed).
2. **Native OpenAI Responses API and Persistent mode (`[D48]`)**: implement
   `crates/epsilon-openai` against OpenAI's native Responses API with normal
   SSE streaming and Persistent mode from day one, including persisted async
   response-ID polling and resume state for long-horizon background runs.
   Concrete wire details (proposed): target `/v1/responses`, expose
   `ThinkingLevel::Max` alongside `XHigh`, omit `reasoning.effort` in
   Persistent mode, validate response IDs with a strict ASCII allowlist, bound
   SSE event buffers, and fail closed on incomplete or failed terminal response
   statuses (`PR-08`).
3. **API-key auth and native web search (`[D51]`)**: authenticate
   `epsilon-openai` via `OPENAI_API_KEY` with an optional `OPENAI_BASE_URL`
   override and wire OpenAI native `web_search` alongside Gemini
   `google_search`. Invoke OpenAI directly from the daemon host rather than
   proxying credentials through an attached client (mirroring `[D19]` and
   ADR 0009, proposed), and redact API secrets from all logs and errors
   (proposed).

## Consequences

- ADR 0009 remains `Accepted` for Gemini; `epsilon-gemini` keeps zero
  multi-provider abstraction tax (`PR-07`).
- Sessions stay on `gemini-4-neon` unless `gpt-6.3-astra` is explicitly chosen
  via `/model`, `--model`, or `EPSILON_MODEL` `[D51]`.
- Long-horizon Persistent mode runs survive disconnects and resume by persisted
  response ID, adding async response-ID polling, resume, and cancellation state
  to `epsilon-openai` `[D48]`.
- Recorded SSE and JSON fixtures behind `ModelClient` support deterministic,
  zero-spend replay tests (`PR-01`, `[D6]` `[D8]`) for both providers.
- Remote hosts running `epsilon daemon` that opt into OpenAI models require
  local `OPENAI_API_KEY` configuration, failing closed when absent (`PR-08`).
- Default retry backoff, poll intervals, and SSE buffer limits are
  `"TBD, measure first"` (proposed).

## Alternatives considered

- Keep Gemini-only `[D5]`: smallest provider surface, but blocks adopting
  `gpt-6.3-astra` and OpenAI Persistent mode `[D46]`.
- OpenAI Chat Completions compatibility shim for both providers: one wire
  adapter, but drops native Responses API Persistent mode `[D48]`, native
  `web_search` `[D51]`, and native Gemini features (ADR 0009).
- Switch the global default model to `gpt-6.3-astra`: exposes OpenAI
  immediately, but causes surprise model switches and violates `[D37]` `[D51]`.
- Defer Persistent mode polling and resume to a later phase: simpler initial
  `epsilon-openai`, but loses day-one long-horizon execution `[D48]`.
