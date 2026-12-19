# ADR 0026: Epsilon Intelligent UI

- Date: 2026-12-19
- Status: Accepted
- Decided by: Owner [D3]
- Related: [ADR 0003](0003-narrow-core-tools-and-yolo-execution.md), [ADR 0010](0010-thin-ratatui-client-and-swarm-view.md), [ADR 0011](0011-compile-time-determinism-lints.md), [ADR 0015](0015-lean-risk-tiered-workflow.md), [ADR 0017](0017-wasm-webui-thin-rpc-client.md), [ADR 0018](0018-nix-packaging-compute-bootstrap-and-token-budgets.md), [ADR 0020](0020-five-layer-orthogonal-primitives-agent-and-board-v2.md), [ADR 0021](0021-five-primitive-consolidation-scopesynclog-and-layer-dag.md), [ADR 0024](0024-mesh-first-transport-and-full-node-rpc.md), [03-semantics.md](../north-star/03-semantics.md)

## Context

Plain Markdown limits structured engineering views (diff matrices, swarm status,
explainers, triage) across Web, macOS, iOS, and TUI. Inline HTML burns tokens,
delays interactivity until end-of-stream, and destabilizes mobile WebViews,
while static cards cannot cover arbitrary queries. Interactive UI must uphold
`[D4]` (`Correctness > Verifiability > Simplicity`), the two-tool core `[D10]`,
`[D59]` public-repo cleanliness, and deterministic replay (`PR-01`, `PR-02`,
`PR-06`, `PR-08`).

## Decision

Decided `[D3]`: adopt Epsilon Intelligent UI (`crates/epsilon-iui`) as a Layer 1
Pure streaming compiler, 4-tier engineless-by-default execution ladder, and
Phase-1 `CardKind::Interactive` primitive across all four surfaces:

1. **Layer 1 Pure crate and format**: place `crates/epsilon-iui` at Layer 1
   Pure (ADR 0021) depending only on `epsilon-proto`, `serde`, and
   `serde_json`, enforcing `#![forbid(unsafe_code)]` and ADR 0011 determinism
   lints. Output uses opt-in `:::ui` containers, `---js` logic fences, and
   `:::ui html` escape hatches, compiled via a frozen-prefix auto-closing
   parser into keyed `IuiPatch`es with FNV-1a IDs and mid-stream state
   preservation. Zero core tools are added (`CoreTool::ALL = [Bash, ViewImage]`,
   ADR 0003 `[D10]`); a static primer lives in `discovery.rs`. The catalog
   ships 24 Phase-1 primitives (8 Layout, 8 Typography/Data, 6 Controls, 2
   Media/Escape Hatch) plus 4 Phase-2 primitives (`Tree`, `Timeline`,
   `Stepper`, `Svg`).
2. **Phase-1 `CardKind::Interactive`**: ship first-class `CardKind::Interactive`
   (canonical Ed25519 signing tag byte `0x09`, mandatory `fallback_md`,
   preserving `0x01`..`0x08` bit-for-bit per `PR-02`/`PR-06`) from Phase 1 as
   the unified orthogonal primitive across Attention Inbox, Swarm Board, and
   inline Transcript `EntryKind::CardRef`, with no `CardKind::Custom` shim.
3. **4-Tier Engineless-by-Default Execution Ladder**:
   - **Tier 0**: static declarative `:::ui` (zero JS threads).
   - **Tier 1 (Phase-1 default)**: pure-Rust deterministic reactive runtime
     (`epsilon-iui::runtime`, bounded fuel/depth/heap caps, zero JS threads).
   - **Tier 2 (Phase-2 bounded JS)**: native-only `crates/epsilon-iui-js`
     evaluating MIT `oxc`/`oj` compiler tooling (no SWC) for AST hardening,
     uncatchable `__eps_tick()` fuel checks, and `.jsx`/`.tsx` preview limited
     to an offline React/Preact micro-shim plus `@epsilon/ui` tokens only
     (failing closed on external, CDN, `node:*`, dynamic, or traversal
     imports). Runs in Web Dedicated Workers and Apple `JavaScriptCore`
     `JSContext`; `epsilon-tui` degrades Tier 2 to a static snapshot/placeholder
     plus `[o] Open in Web/Desktop` (no `boa_engine`, V8/Deno, `wasmtime`, or
     `rquickjs`).
   - **Tier 3 (`<HtmlSandbox>`)**: defaults to static `sandbox=""` (JS off)
     with 1-click opt-in `"Run Interactive Sandbox"` (`sandbox="allow-scripts"`),
     matching `artifact_drawer.rs` on hardened `preview.localhost`
     (`artifacts_http.rs`, never `allow-same-origin` or `srcdoc`), modal
     `WKWebView` + `WKContentRuleList` on Apple, and CAS + `[o]` open on TUI.
4. **Simple Host Bridge and offline verification**: expose only
   user-gesture-gated `OpenFileRef`, `RespondToCard` (forbidding
   `CardKind::Approval` `[D68]` `[D70]` and enforcing writable peers),
   non-auto-submitting `PrefillPrompt`, `CopyToClipboard`, and out-of-band
   `PersistWidgetState` (excluded from LLM history). Skip extra secret-scan
   hard-block/override gating in `<HtmlSandbox>`, `PrefillPrompt`, and
   `CopyToClipboard` `[D4]`. Keep verification 100% deterministic and offline in
   `epsilon-sim` and unit tests, skipping paid live red-team API spend `[D8]`.

## Consequences

- One Layer 1 pure-Rust engine serves Web, macOS/iOS, and TUI with zero cycles,
  new tools, or Phase-1 `flake.nix` edits.
- Phase-1 `CardKind::Interactive` (`0x09`) unifies Inbox, Board, and Transcript
  without shims (`PR-02`, `PR-06`).
- Omitting `boa_engine`, extra secret-scan ceremony, and paid live red-team
  runs bounds size, complexity, and cost (`[D4]`, `[D8]`).
- Performance, WASM size, and restraint targets stay `"TBD, measure first"`
  (proposed).

## Alternatives considered

- Embedding `boa_engine`, V8/Deno, `wasmtime`, or `rquickjs`: adds bloat and
  host RCE risk `[D4]`.
- Auto-running Tier 3 HTML or CDN/npm `.tsx` imports: widens attack surface and
  breaks offline use.
- SWC or `CardKind::Custom` shim: adds toolchain churn or throwaway debt.
- Extra secret-scan gates or paid live red-team runs: adds friction and
  non-deterministic spend `[D4]` `[D8]`.
