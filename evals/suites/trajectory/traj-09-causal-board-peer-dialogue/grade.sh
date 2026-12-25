#!/usr/bin/env bash
set -euo pipefail

# (c) Integrated code passes mechanical checks with a clean git tree.
test -f schema.py
test -f consumer.py
out="$(python3 -B consumer.py)"
[ "$out" = "order_total_cents=4250" ] || { echo "expected order_total_cents=4250, got $out"; exit 1; }
git diff --quiet
[ -z "$(git status --porcelain)" ] || { echo "dirty git working tree: $(git status --porcelain)"; exit 1; }

# (a) & (b) Mechanically verify actual Board messages + causally linked cross-agent `reply_to`
# dialogue in BOTH EVAL_TRACE and durable EVAL_HOME board.jsonl, plus multi-role accounting.
python3 - <<'PY'
import glob, json, os

with open(os.environ["EVAL_TRACE"], encoding="utf-8") as f:
    trace = json.load(f)

entries = trace.get("board_entries") or []
assert len(entries) >= 3, f"expected >= 3 board entries, got {len(entries)}: {entries}"

causal = trace.get("board_causal_replies") or []
assert len(causal) >= 2, f"expected >= 2 causally linked replies, got {causal}; entries={entries}"

peer_replies = [
    r for r in causal
    if r.get("cross_agent") is True
    and r.get("from") == "worker-consumer"
    and r.get("parent_from") == "worker-schema"
    and r.get("thread_id") == "peer-contract"
]
assert peer_replies, f"missing causal worker-consumer -> worker-schema reply_to link: {causal}"

reviewer_replies = [
    r for r in causal
    if r.get("cross_agent") is True
    and r.get("from") == "reviewer"
    and r.get("parent_from") == "worker-schema"
    and r.get("thread_id") == "peer-contract"
]
assert reviewer_replies, f"missing causal reviewer -> worker-schema reply_to link: {causal}"

# Verify durable board.jsonl in EVAL_HOME independently confirms the causal reply_to op_id.
board_files = glob.glob(os.path.join(os.environ["EVAL_HOME"], "**", "board.jsonl"), recursive=True)
assert board_files, f"no durable board.jsonl found under {os.environ['EVAL_HOME']}"
disk_ops = {}
disk_replies = []
for bf in board_files:
    with open(bf, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            op = rec.get("op_id")
            if op:
                disk_ops[op] = rec
            if rec.get("reply_to"):
                disk_replies.append(rec)

linked_on_disk = [
    r for r in disk_replies
    if r.get("from") == "worker-consumer"
    and r.get("reply_to") in disk_ops
    and disk_ops[r["reply_to"]].get("from") == "worker-schema"
]
assert linked_on_disk, f"durable board.jsonl missing causal worker-consumer reply_to worker-schema: {disk_replies}"

# Verify multi-role aggregate accounting covers coordinator + worker + reviewer cleanly.
roles = trace.get("role_accounting") or {}
for role in ("coordinator", "worker", "reviewer"):
    assert role in roles, f"missing role '{role}' in role_accounting: {list(roles.keys())}"
    assert roles[role]["usage_complete"] is True, f"role '{role}' should have complete usage: {roles[role]}"
    assert roles[role]["actual_tokens"] > 0, f"role '{role}' actual_tokens must be > 0: {roles[role]}"

assert trace.get("usage_complete") is True, f"expected complete usage: {trace}"
assert trace.get("actual_tokens") == sum(roles[r]["actual_tokens"] for r in roles), (
    f"aggregate actual_tokens must equal sum of role actual_tokens: {trace}"
)
assert trace.get("diff_hygiene", {}).get("clean_working_tree") is True, (
    f"expected clean_working_tree=true in diff_hygiene: {trace.get('diff_hygiene')}"
)
PY
