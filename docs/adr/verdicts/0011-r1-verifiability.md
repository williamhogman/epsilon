# Verdict: ADR 0011 round 1 verifiability

- Lens: `verifiability`
- Reviewer: `q-adr11-verif` (`sess-1be99e3357ef1969`)
- Commit reviewed: `016d3472edbbd35f2c3dbb597ddf6f0c714bf7f9`
- Result: `REFUTED`

## Concrete checks tried

1. Verified commit metadata, trailers, `Tree:` match (`da0959b3aabf1c4afd9eca7ddb4b3c828029abcc`), allowed paths (`0011` + `README.md`), `wc -w` (`480` <= 600), and `python3 tools/check_docs.py .` (`PASS (31 files)`).
2. Tested crate-local `clippy.toml` in an isolated `git archive` copy under `clippy 0.1.99` / `rustc 1.99.1`: clean workspace exited `0`, planted violations across `epsilon-sim` and `epsilon-proto` failed (`exit 101`), and planted violations in `epsilon-daemon` exited `0`.
3. Ran adversarial bypass checks:
   - Inherited `CLIPPY_CONF_DIR=/tmp` silently suppressed all 7 planted errors in `epsilon-sim` (`exit 0`).
   - Inline `#[allow(clippy::disallowed_types, clippy::disallowed_methods)]` silently suppressed all 7 errors under `-D warnings`, whereas `[lints.clippy]` `forbid` rejected `#[allow(...)]` with `error[E0453]` (`exit 101`).
   - Adding a new `clippy.toml` over a warm cache without touching `.rs` files reused stale cache and exited `0`.

## Refutation grounds (logged dissent)

1. `tools/verify` does not unset inherited `CLIPPY_CONF_DIR`, allowing silent bypass while reporting `clippy=pass`.
2. Consequence 5 bans `#[allow(...)]` in prose only; `-D warnings` permits it unless `[lints.clippy]` uses `forbid` and the three `clippy.toml` files join the protected set.
3. Initial landing over a warm `CARGO_TARGET_DIR` can false-PASS without a cold check or planted-violation verification.
