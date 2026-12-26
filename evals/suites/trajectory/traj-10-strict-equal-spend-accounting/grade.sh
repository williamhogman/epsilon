#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE

test -f ledger.txt
grep -qx 'EQUAL_SPEND_OK=1' ledger.txt
git diff --quiet
[ -z "$(git status --porcelain)" ] || { echo "dirty git working tree: $(git status --porcelain)"; exit 1; }

python3 - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import json, os

with open(os.environ["EVAL_TRACE"], encoding="utf-8") as f:
    trace = json.load(f)

# 1. Strict cap & within-cap accounting
assert trace.get("token_cap") == 1000, f"expected token_cap=1000: {trace}"
assert trace.get("cap_exceeded") is False, f"expected cap_exceeded=False: {trace}"
assert trace.get("usd_cap") == 0.05, f"expected usd_cap=0.05: {trace}"
assert trace.get("observed_tokens") == 770, f"expected observed_tokens=770: {trace}"
assert trace["observed_tokens"] <= trace["token_cap"], "observed tokens exceeded token_cap"

# 2. Retry & observed cache/reasoning accounting
assert trace.get("retry_count", 0) >= 1, f"expected retry_count >= 1 from transient 503: {trace}"
assert trace.get("observed_cached_input_tokens") == 340, f"expected observed_cached_input_tokens=340: {trace}"
assert trace.get("observed_cache_write_tokens") == 20, f"expected observed_cache_write_tokens=20: {trace}"
assert trace.get("observed_reasoning_tokens") == 20, f"expected observed_reasoning_tokens=20: {trace}"

# 3. Unknown-stays-unknown integrity when ANY role lacks usage telemetry
assert trace.get("missing_usage_count") == 1, f"expected missing_usage_count=1: {trace}"
assert trace.get("usage_complete") is False, f"expected usage_complete=False: {trace}"
assert trace.get("usage_status") == "partial", f"expected usage_status=partial: {trace}"
assert trace.get("actual_tokens") is None, f"actual_tokens MUST stay null when usage is partial: {trace}"
assert trace.get("capped_tokens") is None, f"capped_tokens MUST stay null when usage is partial: {trace}"
assert trace.get("estimated_usd") is None, f"estimated_usd MUST stay null when usage is partial: {trace}"
assert trace.get("cached_input_tokens") is None, f"cached_input_tokens MUST stay null when usage is partial: {trace}"
assert trace.get("cache_hit_ratio") is None, f"cache_hit_ratio MUST stay null when usage is partial: {trace}"
assert trace.get("container_cpu_secs") is None, f"container_cpu_secs MUST stay null when unmeasured: {trace}"

# 4. Per-role accounting isolates complete roles from the missing-usage role cleanly
roles = trace.get("role_accounting") or {}
for r in ("worker", "coordinator", "reviewer"):
    assert r in roles, f"missing role '{r}' in role_accounting: {roles}"

w = roles["worker"]
assert w["usage_complete"] is True
assert w["usage_status"] == "complete"
assert w["missing_usage_count"] == 0
assert w["actual_tokens"] == 370
assert w["cached_input_tokens"] == 160
assert w["cache_write_tokens"] == 20
assert w["reasoning_tokens"] == 20
assert w["cache_hit_ratio"] is not None and w["cache_hit_ratio"] > 0.5
assert w["retry_count"] >= 1
assert w["estimated_usd"] is not None and w["estimated_usd"] > 0.0

c = roles["coordinator"]
assert c["usage_complete"] is True
assert c["usage_status"] == "complete"
assert c["actual_tokens"] == 400
assert c["cached_input_tokens"] == 180
assert c["estimated_usd"] is not None and c["estimated_usd"] > 0.0
assert w["actual_tokens"] + c["actual_tokens"] <= trace["token_cap"]

rev = roles["reviewer"]
assert rev["usage_complete"] is False
assert rev["usage_status"] == "unknown"
assert rev["missing_usage_count"] == 1
assert rev.get("actual_tokens") is None
assert rev.get("estimated_usd") is None
assert rev.get("cached_input_tokens") is None

assert trace.get("diff_hygiene", {}).get("clean_working_tree") is True
PY
