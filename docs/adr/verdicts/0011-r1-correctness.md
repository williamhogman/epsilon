# Verdict: ADR 0011 round 1 correctness

- Lens: `correctness`
- Reviewer: `q-adr11-corr` (`sess-495c5a892fa75b2d`)
- Commit reviewed: `016d3472edbbd35f2c3dbb597ddf6f0c714bf7f9`
- Result: `NO REFUTATION`

## Concrete checks tried

1. Verified `git show 016d3472edbbd35f2c3dbb597ddf6f0c714bf7f9`, `python3 tools/check_docs.py .` (`PASS (31 files)`), `wc -w` (`480` words <= 600), all 7 trait names against `crates/epsilon-core/src/seams.rs`, all 9 workspace crate names against `Cargo.toml`, and consistency with `[D4]`, `[D6]`, and ADRs 0001 through 0010.
2. Copied workspace to `/tmp` with identical `clippy.toml` files in `epsilon-proto`, `epsilon-core`, and `epsilon-sim` under pinned `rustc 1.99.1` / `clippy 0.1.99`. Ran `cargo clippy --workspace --all-targets -- -D warnings`: `EXIT=0` with zero false positives from proc-macros, dev-dependencies, absent `rand` dep, or I/O crates.
3. Planted all 6 banned paths plus canonical paths and type aliases (`std::collections::hash_map::HashMap`, `HashSet`, `.collect()`, `Default::default()`, `SystemTime::now()`, `Instant::now()`, `rand::rng()`, `#[allow(deprecated)] rand::thread_rng()`) across `lib`, unit test, and integration test targets in `epsilon-proto`, `epsilon-core`, and `epsilon-sim`. Every planted violation failed Clippy.
4. Verified `CLIPPY_CONF_DIR` override bypasses bans (matching the ADR caveat), crate-local `clippy.toml` overrides workspace-root config, removed dependency items emit non-fatal warnings (`EXIT=0`), and initial `clippy.toml` addition over a warm cache requires clean/invalidated check.

## Non-blocking observations

- Force a cold check of the three pure crates when landing initial `clippy.toml` files over a warm `CARGO_TARGET_DIR`.
- Consider unsetting inherited `CLIPPY_CONF_DIR` in `tools/verify` in a future protected-set change.
- Unlisted paths (`rand::random`, `OsRng`, `RandomState`) remain disclosed and covered by `PR-01` replay.
