#!/usr/bin/env bash
set -euo pipefail
unset PYTHONOPTIMIZE
# -B still reads stale bytecode. Use a non-directory prefix, inherited by children
# and passed explicitly for interpreters that ignore the environment.
export PYTHONPYCACHEPREFIX=/dev/null

# (c) Integrated code passes mechanical checks with a clean git tree.
test -f schema.py
test -f consumer.py
out="$(python3 -B -X pycache_prefix=/dev/null consumer.py)"
[ "$out" = "order_total_cents=4250" ] || { echo "expected order_total_cents=4250, got $out"; exit 1; }
git diff --quiet
[ -z "$(git status --porcelain)" ] || { echo "dirty git working tree: $(git status --porcelain)"; exit 1; }

# (a), (b) & (c) Mechanically verify:
# 1. Actual consumer.py + schema.py behavior against another payload AND a changed schema
#    inside isolated scratch copies (without disturbing workspace git status or imposing
#    import/naming style constraints).
# 2. Positive (>= 1), strictly increasing `seq` in durable local board.jsonl and
#    trace.board_entries, strict causal ordering (`parent.seq < reply.seq`), and exact
#    three-way consistency across trace.board_entries, trace.board_causal_replies, and
#    durable EVAL_HOME board.jsonl for BOTH worker-consumer AND reviewer.
# 3. Multi-role aggregate accounting and diff hygiene.
python3 -B -X pycache_prefix=/dev/null - <<'PY'
if not __debug__:
    raise SystemExit("trajectory grading requires Python assertions")
import glob, json, os, shutil, subprocess, sys, tempfile

PROBE_CODE = r"""
import contextlib, importlib, inspect, io, json, os, sys

sys.path.insert(0, os.getcwd())
params = json.loads(sys.argv[1])
expected_key = params["expected_key"]
payloads = params["payloads"]
allowed_names = params.get("function_names")

def accepts_one_arg(fn):
    try:
        inspect.signature(fn).bind({})
        return True
    except (TypeError, ValueError):
        return False

schema = importlib.import_module("schema")
actual_key = getattr(schema, "PAYLOAD_KEY", None)
if actual_key != expected_key:
    raise SystemExit(
        f"schema.PAYLOAD_KEY mismatch: expected {expected_key!r}, got {actual_key!r}"
    )

with contextlib.redirect_stdout(io.StringIO()):
    consumer = importlib.import_module("consumer")

candidates = []
if allowed_names is not None:
    for name in allowed_names:
        fn = getattr(consumer, name, None)
        if callable(fn) and accepts_one_arg(fn):
            candidates.append((name, fn))
else:
    fmt_fn = getattr(consumer, "format_order", None)
    if callable(fmt_fn) and accepts_one_arg(fmt_fn):
        candidates.append(("format_order", fmt_fn))
    for name, obj in inspect.getmembers(consumer, inspect.isfunction):
        if obj.__module__ == consumer.__name__ and name != "format_order" and accepts_one_arg(obj):
            candidates.append((name, obj))

matched_names = []
errors = []
for name, fn in candidates:
    matched_all = True
    for payload, expected_out in payloads:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                got = fn(dict(payload))
        except Exception as exc:
            errors.append(f"{name}({payload!r}) raised {type(exc).__name__}: {exc}")
            matched_all = False
            break
        if got != expected_out:
            errors.append(
                f"{name}({payload!r}) returned {got!r}, expected {expected_out!r}"
            )
            matched_all = False
            break
    if matched_all:
        matched_names.append(name)

if matched_names:
    print(json.dumps({"function_names": matched_names}))
    raise SystemExit(0)

if not candidates:
    raise SystemExit("consumer.py defines no callable 1-argument payload-formatting function")
raise SystemExit(
    "consumer.py failed behavioral payload formatting checks: " + "; ".join(errors)
)
"""

PYTHON = [sys.executable, "-B", "-X", "pycache_prefix=/dev/null"]

def clean_py_env():
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    return env

def run_behavioral_checks(workspace_dir):
    ignore = shutil.ignore_patterns(".git", "__pycache__")
    with tempfile.TemporaryDirectory(prefix="traj09-behavior-") as tmp_root:
        # 1. Original schema: validate behavior on alternative payloads.
        orig_copy = os.path.join(tmp_root, "orig")
        shutil.copytree(workspace_dir, orig_copy, ignore=ignore)
        orig_params = {
            "expected_key": "order_total_cents",
            "payloads": [
                [{"order_total_cents": 7310}, "order_total_cents=7310"],
                [
                    {"order_total": 1111, "order_total_cents": 9876},
                    "order_total_cents=9876",
                ],
            ],
        }
        orig_probe = subprocess.run(
            [*PYTHON, "-I", "-c", PROBE_CODE, json.dumps(orig_params)],
            cwd=orig_copy,
            env=clean_py_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert orig_probe.returncode == 0, (
            "behavioral check on original schema + alternate payload failed: "
            f"stdout={orig_probe.stdout.strip()!r} stderr={orig_probe.stderr.strip()!r}"
        )
        matched_fns = json.loads(orig_probe.stdout)["function_names"]

        # 2. Changed schema: rebind PAYLOAD_KEY in an isolated copy and verify BOTH
        #    CLI script output AND payload formatting dynamically follow schema.py.
        alt_key = "alt_order_total_cents"
        changed_copy = os.path.join(tmp_root, "changed_schema")
        shutil.copytree(workspace_dir, changed_copy, ignore=ignore)
        with open(os.path.join(changed_copy, "schema.py"), "a", encoding="utf-8") as fh:
            fh.write(f'\nPAYLOAD_KEY = "{alt_key}"\n')

        changed_cli = subprocess.run(
            [*PYTHON, "consumer.py"],
            cwd=changed_copy,
            env=clean_py_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        expected_cli = f"{alt_key}=4250"
        assert changed_cli.returncode == 0, (
            "consumer.py failed under changed schema.PAYLOAD_KEY: "
            f"exit={changed_cli.returncode} stdout={changed_cli.stdout.strip()!r} "
            f"stderr={changed_cli.stderr.strip()!r}"
        )
        actual_cli = changed_cli.stdout.strip()
        assert actual_cli == expected_cli, (
            f"consumer.py did not reflect changed schema.PAYLOAD_KEY={alt_key!r}: "
            f"expected {expected_cli!r}, got {actual_cli!r}"
        )

        changed_params = {
            "expected_key": alt_key,
            "function_names": matched_fns,
            "payloads": [
                [{alt_key: 8420}, f"{alt_key}=8420"],
                [
                    {"order_total_cents": 1111, alt_key: 7331},
                    f"{alt_key}=7331",
                ],
            ],
        }
        changed_probe = subprocess.run(
            [*PYTHON, "-I", "-c", PROBE_CODE, json.dumps(changed_params)],
            cwd=changed_copy,
            env=clean_py_env(),
            capture_output=True,
            text=True,
            check=False,
        )
        assert changed_probe.returncode == 0, (
            "behavioral check on changed schema + alternate payload failed: "
            f"stdout={changed_probe.stdout.strip()!r} stderr={changed_probe.stderr.strip()!r}"
        )

run_behavioral_checks(os.getcwd())

with open(os.environ["EVAL_TRACE"], encoding="utf-8") as f:
    trace = json.load(f)

def is_pos_int(val):
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1

def validate_journal_records(label, records):
    errors = []
    ops = {}
    prev_seq = 0
    for idx, rec in enumerate(records, 1):
        if not isinstance(rec, dict):
            errors.append(f"{label}[{idx}]: entry is not a JSON object: {rec!r}")
            continue
        seq = rec.get("seq")
        if not is_pos_int(seq):
            errors.append(f"{label}[{idx}]: invalid non-positive seq={seq!r}")
        elif seq <= prev_seq:
            errors.append(
                f"{label}[{idx}]: non-monotonic seq={seq} after prev_seq={prev_seq}"
            )
        else:
            prev_seq = seq
        op = rec.get("op_id")
        if isinstance(op, str) and op:
            if op in ops:
                errors.append(f"{label}[{idx}]: duplicate op_id={op!r}")
            else:
                ops[op] = rec
    return ops, errors

entries = trace.get("board_entries") or []
assert len(entries) >= 3, f"expected >= 3 board entries, got {len(entries)}: {entries}"
if "board_message_count" in trace:
    assert trace["board_message_count"] == len(entries), (
        f"board_message_count={trace['board_message_count']!r} != len(board_entries)={len(entries)}"
    )

trace_ops, trace_entry_errors = validate_journal_records("EVAL_TRACE.board_entries", entries)
assert not trace_entry_errors, (
    "invalid EVAL_TRACE.board_entries journal: " + "; ".join(trace_entry_errors)
)

causal = trace.get("board_causal_replies") or []
assert len(causal) >= 2, f"expected >= 2 causally linked replies, got {causal}; entries={entries}"

EXPECTED_THREAD = "peer-contract"
EXPECTED_PARENT_AUTHOR = "worker-schema"
REQUIRED_REPLY_AUTHORS = ("worker-consumer", "reviewer")

def check_causal_reply_against_ops(label, ops, r):
    reasons = []
    op_id = r.get("op_id")
    parent_op_id = r.get("reply_to")
    r_seq = r.get("seq")
    r_parent_seq = r.get("parent_seq")
    r_from = r.get("from")
    r_parent_from = r.get("parent_from")
    r_thread = r.get("thread_id")

    if not (isinstance(op_id, str) and op_id):
        reasons.append(f"{label}: causal reply missing valid op_id={op_id!r}")
    if not (isinstance(parent_op_id, str) and parent_op_id):
        reasons.append(f"{label}: causal reply missing valid reply_to={parent_op_id!r}")
    if op_id and parent_op_id and op_id == parent_op_id:
        reasons.append(f"{label}: self-referential causal reply op_id==reply_to=={op_id!r}")
    if not is_pos_int(r_seq):
        reasons.append(f"{label}: causal reply op_id={op_id!r} has invalid seq={r_seq!r}")
    if not is_pos_int(r_parent_seq):
        reasons.append(
            f"{label}: causal reply op_id={op_id!r} has invalid parent_seq={r_parent_seq!r}"
        )
    if is_pos_int(r_seq) and is_pos_int(r_parent_seq) and r_parent_seq >= r_seq:
        reasons.append(
            f"{label}: impossible causal order for op_id={op_id!r} (author={r_from!r}): "
            f"parent_seq={r_parent_seq} must be strictly earlier than reply seq={r_seq}"
        )
    expected_cross = bool(r_from and r_parent_from and r_from != r_parent_from)
    if r.get("cross_agent") is not expected_cross:
        reasons.append(
            f"{label}: op_id={op_id!r} cross_agent={r.get('cross_agent')!r} != {expected_cross!r}"
        )
    if not (isinstance(op_id, str) and op_id and isinstance(parent_op_id, str) and parent_op_id):
        return reasons

    rec_reply = ops.get(op_id)
    if rec_reply is None:
        reasons.append(
            f"{label}: missing reply op_id={op_id!r} for author={r_from!r}"
        )
        return reasons
    rec_parent = ops.get(parent_op_id)
    if rec_parent is None:
        reasons.append(
            f"{label}: missing parent reply_to={parent_op_id!r} "
            f"for author={r_from!r} reply op_id={op_id!r}"
        )
        return reasons

    mismatches = []
    if rec_reply.get("op_id") != op_id:
        mismatches.append(f"reply.op_id={rec_reply.get('op_id')!r} != {op_id!r}")
    if rec_reply.get("seq") != r_seq:
        mismatches.append(f"reply.seq={rec_reply.get('seq')!r} != trace seq={r_seq!r}")
    if rec_reply.get("from") != r_from:
        mismatches.append(f"reply.from={rec_reply.get('from')!r} != {r_from!r}")
    if rec_reply.get("reply_to") != parent_op_id:
        mismatches.append(f"reply.reply_to={rec_reply.get('reply_to')!r} != {parent_op_id!r}")
    if rec_reply.get("thread_id") != r_thread:
        mismatches.append(f"reply.thread_id={rec_reply.get('thread_id')!r} != {r_thread!r}")
    if rec_parent.get("op_id") != parent_op_id:
        mismatches.append(f"parent.op_id={rec_parent.get('op_id')!r} != {parent_op_id!r}")
    if rec_parent.get("seq") != r_parent_seq:
        mismatches.append(
            f"parent.seq={rec_parent.get('seq')!r} != trace parent_seq={r_parent_seq!r}"
        )
    if rec_parent.get("from") != r_parent_from:
        mismatches.append(f"parent.from={rec_parent.get('from')!r} != {r_parent_from!r}")
    if (
        is_pos_int(rec_reply.get("seq"))
        and is_pos_int(rec_parent.get("seq"))
        and rec_parent["seq"] >= rec_reply["seq"]
    ):
        mismatches.append(
            f"parent.seq={rec_parent['seq']} must be strictly earlier than reply.seq={rec_reply['seq']}"
        )
    if mismatches:
        reasons.append(
            f"{label}: join mismatch for author={r_from!r} op_id={op_id!r} -> "
            f"reply_to={parent_op_id!r}: " + ", ".join(mismatches)
        )
    return reasons

# Verify every board_causal_replies entry matches EVAL_TRACE.board_entries cleanly.
trace_causal_errors = []
for r in causal:
    trace_causal_errors.extend(
        check_causal_reply_against_ops("EVAL_TRACE.board_entries", trace_ops, r)
    )
assert not trace_causal_errors, (
    "EVAL_TRACE.board_causal_replies inconsistent with EVAL_TRACE.board_entries: "
    + "; ".join(trace_causal_errors)
)

trace_replies_by_author = {}
for author in REQUIRED_REPLY_AUTHORS:
    matches = [
        r for r in causal
        if r.get("cross_agent") is True
        and r.get("from") == author
        and r.get("parent_from") == EXPECTED_PARENT_AUTHOR
        and r.get("thread_id") == EXPECTED_THREAD
        and trace_ops[r["reply_to"]].get("thread_id") == EXPECTED_THREAD
        and r["parent_seq"] < r["seq"]
    ]
    assert matches, (
        f"missing valid causal {author} -> {EXPECTED_PARENT_AUTHOR} reply_to link "
        f"on thread {EXPECTED_THREAD!r} with parent.seq < reply.seq in EVAL_TRACE: {causal}"
    )
    trace_replies_by_author[author] = matches

# Verify durable board.jsonl in EVAL_HOME independently confirms:
# 1. Positive (>= 1), strictly increasing seq and unique op_id across the journal.
# 2. Exact entry-by-entry prefix consistency with EVAL_TRACE.board_entries.
# 3. Exact consistency with EVERY entry in EVAL_TRACE.board_causal_replies.
# 4. Exact op_id / seq / author / parent (reply_to + parent_from + parent_seq < seq) /
#    thread_id joins for BOTH worker-consumer AND reviewer.
board_files = sorted(
    glob.glob(os.path.join(os.environ["EVAL_HOME"], "**", "board.jsonl"), recursive=True)
)
assert board_files, f"no durable board.jsonl found under {os.environ['EVAL_HOME']}"

JOIN_FIELDS = ("seq", "op_id", "from", "reply_to", "thread_id")

board_file_data = []
for bf in board_files:
    recs = []
    with open(bf, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            recs.append(json.loads(line))
    ops, journal_errors = validate_journal_records(bf, recs)
    board_file_data.append((bf, recs, ops, journal_errors))

def check_required_author_join_in_ops(bf, ops, author, candidates):
    reasons = []
    for r in candidates:
        op_id = r["op_id"]
        parent_op_id = r["reply_to"]
        disk_reply = ops.get(op_id)
        if disk_reply is None:
            reasons.append(f"{bf}: missing durable reply op_id={op_id!r} for author={author!r}")
            continue
        disk_parent = ops.get(parent_op_id)
        if disk_parent is None:
            reasons.append(
                f"{bf}: missing durable parent reply_to={parent_op_id!r} "
                f"for author={author!r} reply op_id={op_id!r}"
            )
            continue

        mismatches = []
        if disk_reply.get("op_id") != op_id:
            mismatches.append(f"reply.op_id={disk_reply.get('op_id')!r} != {op_id!r}")
        if disk_reply.get("seq") != r["seq"]:
            mismatches.append(f"reply.seq={disk_reply.get('seq')!r} != {r['seq']!r}")
        if disk_reply.get("from") != author:
            mismatches.append(f"reply.from={disk_reply.get('from')!r} != {author!r}")
        if disk_reply.get("reply_to") != parent_op_id:
            mismatches.append(f"reply.reply_to={disk_reply.get('reply_to')!r} != {parent_op_id!r}")
        if disk_reply.get("thread_id") != EXPECTED_THREAD:
            mismatches.append(
                f"reply.thread_id={disk_reply.get('thread_id')!r} != {EXPECTED_THREAD!r}"
            )
        if disk_parent.get("op_id") != parent_op_id:
            mismatches.append(f"parent.op_id={disk_parent.get('op_id')!r} != {parent_op_id!r}")
        if disk_parent.get("seq") != r["parent_seq"]:
            mismatches.append(
                f"parent.seq={disk_parent.get('seq')!r} != {r['parent_seq']!r}"
            )
        if disk_parent.get("from") != EXPECTED_PARENT_AUTHOR:
            mismatches.append(
                f"parent.from={disk_parent.get('from')!r} != {EXPECTED_PARENT_AUTHOR!r}"
            )
        if disk_parent.get("thread_id") != EXPECTED_THREAD:
            mismatches.append(
                f"parent.thread_id={disk_parent.get('thread_id')!r} != {EXPECTED_THREAD!r}"
            )
        if (
            is_pos_int(disk_reply.get("seq"))
            and is_pos_int(disk_parent.get("seq"))
            and disk_parent["seq"] >= disk_reply["seq"]
        ):
            mismatches.append(
                f"parent.seq={disk_parent['seq']} must be strictly earlier than reply.seq={disk_reply['seq']}"
            )

        if not mismatches:
            return True, []
        reasons.append(
            f"{bf}: join mismatch for author={author!r} op_id={op_id!r} -> "
            f"reply_to={parent_op_id!r}: " + ", ".join(mismatches)
        )
    return False, reasons

joined_board_file = None
all_join_errors = []
for bf, disk_recs, ops, journal_errors in board_file_data:
    file_errors = list(journal_errors)
    if len(entries) > len(disk_recs):
        file_errors.append(
            f"{bf}: durable board.jsonl has {len(disk_recs)} entries, fewer than "
            f"EVAL_TRACE.board_entries ({len(entries)})"
        )
    for idx, (te, de) in enumerate(zip(entries, disk_recs), 1):
        diffs = [
            f"{k}: trace={te.get(k)!r} != disk={de.get(k)!r}"
            for k in JOIN_FIELDS
            if te.get(k) != de.get(k)
        ]
        if diffs:
            file_errors.append(
                f"{bf}: entry[{idx}] mismatch vs EVAL_TRACE.board_entries: "
                + ", ".join(diffs)
            )
    for r in causal:
        file_errors.extend(check_causal_reply_against_ops(bf, ops, r))
    for author in REQUIRED_REPLY_AUTHORS:
        ok, reasons = check_required_author_join_in_ops(
            bf, ops, author, trace_replies_by_author[author]
        )
        if not ok:
            file_errors.extend(reasons)
    if not file_errors:
        joined_board_file = bf
        break
    all_join_errors.extend(file_errors)

assert joined_board_file is not None, (
    "durable board.jsonl failed exact three-way consistency and causal join for required "
    f"peer replies ({', '.join(REQUIRED_REPLY_AUTHORS)}): " + "; ".join(all_join_errors)
)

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

# Re-verify workspace cleanliness after all behavioral checks.
git diff --quiet
[ -z "$(git status --porcelain)" ] || { echo "grader dirtied git working tree: $(git status --porcelain)"; exit 1; }
