# Verdict: ADR 0011 round 1 simplicity

- Lens: `simplicity`
- Reviewer: `q-adr11-simp` (`sess-13b83ac9d8d31602`)
- Commit reviewed: `016d3472edbbd35f2c3dbb597ddf6f0c714bf7f9`
- Result: `NO REFUTATION`

## Concrete checks tried

1. Verified `git show --stat 016d3472edbbd35f2c3dbb597ddf6f0c714bf7f9` touched only `docs/adr/0011-compile-time-determinism-lints.md` and `docs/adr/README.md`, `Tree:` matched `HEAD^{tree}` (`da0959b3aabf1c4afd9eca7ddb4b3c828029abcc`), `wc -w` was `480` (<= 600), and `python3 tools/check_docs.py .` returned `PASS (31 files)`.
2. Tested crate-local `clippy.toml` isolation under pinned `clippy 0.1.99` (`rustc 1.99.1`): rejected `HashMap` and `Instant::now` in a pure crate integration test, allowed both in an I/O crate, ignored absent `rand::*` paths, passed with zero violations on `epsilon-proto`, `epsilon-core`, and `epsilon-sim`, and failed immediately on `epsilon-gemini/src/auth.rs:452` when applied to I/O crates.
3. Evaluated single-decision compliance and simpler alternatives (workspace-root `clippy.toml` + `allow` in 6 I/O crates, second `CLIPPY_CONF_DIR` pass in `tools/verify`, symlinks, custom scripts). Every alternative touched more files, suppressed future disallowed lints in I/O crates, or diverged from `cargo clippy --workspace --all-targets -- -D warnings`. Three identical 12-line crate-local `clippy.toml` files is the smallest mechanism with zero new crates or `tools/verify` edits.

## Non-blocking observations

- `Cargo.lock` pins `rand 0.9.5` where `rand::thread_rng` is already deprecated under `-D warnings`; keeping one static TOML line adds negligible complexity.
