# Verdict: ADR 0012 round 2 verifiability

- Lens: `verifiability`
- Reviewer: `q-adr12-r2-verif` (`sess-84e96c53028b3709`)
- Commit reviewed: `e55caf00dd148275da0235cde61ac792928c2db2`
- Result: `NO REFUTATION`

## Concrete checks tried

1. Verified commit metadata, trailers, `Tree:` match (`4b86344c416091309c2032a9aad6a5222ab609fe`), allowed paths, index parity, `wc -w` (`558`; simulated `Accepted` with 3-verdict links `561` <= 600), `python3 tools/check_docs.py .` (`PASS (36 files)`), `--selftest` (`PASS`), and zero `[D59]` hygiene violations.
2. Verified all four Round 1 verifiability refutations resolved against `main` merge commits (`7/7` matched `Tree == HEAD^{tree}`) and adversarial bypasses: fail-closed host `CODEOWNERS`/ruleset approval in Tier 2 and exact commit/tree binding in Tier 1 without hash cycles or PR spoofing; trusted `base` loading for manifest, checker, and gates; full `base...head` diff scope with closed `Verified` enum `{full, docs}` and trailer-preserving merges; removal of `non-trivial` exemption and scoped `docs/adr/` index-parity exception.

## Non-blocking observations

- Pin the explicit docs-only path allowlist and load `base` checks from `main` tip when landing the Tier 2 checker commit, keeping `docs/open-questions.md` updates separate from protected-set ADR acceptance commits.
