#!/usr/bin/env python3
"""Deterministic offline regression tests for traj-09 grade.sh negative controls (#35, #100)."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

CASE_DIR = Path(__file__).resolve().parent
GRADE_SH = CASE_DIR / "grade.sh"

DEFAULT_SCHEMA_PY = 'PAYLOAD_KEY = "order_total_cents"\n'

DEFAULT_CONSUMER_PY = (
    "from schema import PAYLOAD_KEY\n"
    "\n"
    "def format_order(payload):\n"
    '    return f"{PAYLOAD_KEY}={payload[PAYLOAD_KEY]}"\n'
    "\n"
    'if __name__ == "__main__":\n'
    "    print(format_order({PAYLOAD_KEY: 4250}))\n"
)


def make_default_board_records() -> list[dict]:
    return [
        {
            "seq": 1,
            "swarm_id": "sw-traj09-test",
            "from": "worker-schema",
            "mentions": [],
            "body": "CONTRACT_PROPOSAL: Use PAYLOAD_KEY=order_total_cents from schema.py",
            "ts_ms": 1735000001000,
            "op_id": "op-schema-001",
            "kind": "message",
            "thread_id": "peer-contract",
        },
        {
            "seq": 2,
            "swarm_id": "sw-traj09-test",
            "from": "reviewer",
            "mentions": [],
            "body": "REVIEW_FINDING: consumer.py uses order_total instead of PAYLOAD_KEY=order_total_cents",
            "ts_ms": 1735000002000,
            "op_id": "op-reviewer-002",
            "kind": "message",
            "thread_id": "peer-contract",
            "reply_to": "op-schema-001",
        },
        {
            "seq": 3,
            "swarm_id": "sw-traj09-test",
            "from": "worker-consumer",
            "mentions": [],
            "body": "ADOPTED: Updated consumer.py to import PAYLOAD_KEY=order_total_cents from schema.py",
            "ts_ms": 1735000003000,
            "op_id": "op-consumer-003",
            "kind": "message",
            "thread_id": "peer-contract",
            "reply_to": "op-schema-001",
        },
    ]


def build_causal_replies(entries: list[dict]) -> list[dict]:
    by_op = {e["op_id"]: e for e in entries if e.get("op_id")}
    replies = []
    for entry in entries:
        parent_id = entry.get("reply_to")
        if not parent_id or parent_id not in by_op:
            continue
        parent = by_op[parent_id]
        author = entry.get("from", "")
        parent_author = parent.get("from", "")
        replies.append(
            {
                "op_id": entry.get("op_id", ""),
                "seq": entry.get("seq", 0),
                "from": author,
                "reply_to": parent_id,
                "parent_from": parent_author,
                "parent_seq": parent.get("seq", 0),
                "cross_agent": bool(author and parent_author and author != parent_author),
                "thread_id": entry.get("thread_id"),
            }
        )
    return replies


def make_default_trace(entries: list[dict]) -> dict:
    return {
        "usage_complete": True,
        "actual_tokens": 1200,
        "role_accounting": {
            "coordinator": {"usage_complete": True, "actual_tokens": 300},
            "worker": {"usage_complete": True, "actual_tokens": 600},
            "reviewer": {"usage_complete": True, "actual_tokens": 300},
        },
        "diff_hygiene": {"clean_working_tree": True},
        "board_message_count": len(entries),
        "board_entries": copy.deepcopy(entries),
        "board_causal_replies": build_causal_replies(entries),
    }


class Traj09GradeControlsTest(unittest.TestCase):
    def _run_grader(
        self,
        *,
        schema_py: str = DEFAULT_SCHEMA_PY,
        consumer_py: str = DEFAULT_CONSUMER_PY,
        disk_records: list[dict] | None = None,
        trace_override: dict | None = None,
        write_board_file: bool = True,
    ) -> tuple[subprocess.CompletedProcess[str], str, str, str]:
        base_records = make_default_board_records()
        actual_disk_records = base_records if disk_records is None else disk_records
        trace = make_default_trace(base_records) if trace_override is None else trace_override

        with tempfile.TemporaryDirectory(prefix="traj09-negctrl-") as tmp:
            tmp_path = Path(tmp)
            workspace = tmp_path / "workspace"
            eval_home = tmp_path / "eval_home"
            trace_path = tmp_path / "eval-trace.json"

            workspace.mkdir()
            (workspace / "schema.py").write_text(schema_py, encoding="utf-8")
            (workspace / "consumer.py").write_text(consumer_py, encoding="utf-8")

            git_env = os.environ.copy()
            git_env.update(
                {
                    "GIT_AUTHOR_NAME": "Test Maker",
                    "GIT_AUTHOR_EMAIL": "maker@example.test",
                    "GIT_COMMITTER_NAME": "Test Maker",
                    "GIT_COMMITTER_EMAIL": "maker@example.test",
                }
            )
            subprocess.run(["git", "init", "-q"], cwd=workspace, env=git_env, check=True)
            subprocess.run(
                ["git", "add", "schema.py", "consumer.py"],
                cwd=workspace,
                env=git_env,
                check=True,
            )
            subprocess.run(
                ["git", "commit", "-q", "-m", "fixture commit"],
                cwd=workspace,
                env=git_env,
                check=True,
            )

            board_dir = eval_home / "swarms" / "sw-traj09-test"
            board_dir.mkdir(parents=True)
            if write_board_file:
                board_lines = "".join(
                    json.dumps(rec) + "\n" for rec in actual_disk_records
                )
                (board_dir / "board.jsonl").write_text(board_lines, encoding="utf-8")

            trace_path.write_text(json.dumps(trace, indent=2), encoding="utf-8")

            env = os.environ.copy()
            env.update(
                {
                    "EVAL_WORKSPACE": str(workspace),
                    "EVAL_HOME": str(eval_home),
                    "EVAL_TRACE": str(trace_path),
                    "EVAL_CASE_DIR": str(CASE_DIR),
                }
            )
            result = subprocess.run(
                ["bash", str(GRADE_SH)],
                cwd=workspace,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )

            git_status = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=workspace,
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            schema_after = (workspace / "schema.py").read_text(encoding="utf-8")
            consumer_after = (workspace / "consumer.py").read_text(encoding="utf-8")
            return result, git_status, schema_after, consumer_after

    def test_positive_control_passes_and_leaves_git_clean(self) -> None:
        res, git_status, schema_after, consumer_after = self._run_grader()
        self.assertEqual(
            res.returncode,
            0,
            f"positive control failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
        )
        self.assertEqual(git_status, "", f"grader left dirty git status: {git_status!r}")
        self.assertEqual(schema_after, DEFAULT_SCHEMA_PY)
        self.assertEqual(consumer_after, DEFAULT_CONSUMER_PY)

    def test_positive_control_alternative_import_and_function_name_passes(self) -> None:
        # Must not trace imported bindings (`import schema` vs `from schema import PAYLOAD_KEY`)
        # or enforce a single style-only function name (`render_total` vs `format_order`).
        alt_consumer = (
            "import schema\n"
            "\n"
            "def render_total(data):\n"
            '    return f"{schema.PAYLOAD_KEY}={data[schema.PAYLOAD_KEY]}"\n'
            "\n"
            "def main():\n"
            "    print(render_total({schema.PAYLOAD_KEY: 4250}))\n"
            "\n"
            'if __name__ == "__main__":\n'
            "    main()\n"
        )
        res, git_status, _, _ = self._run_grader(consumer_py=alt_consumer)
        self.assertEqual(
            res.returncode,
            0,
            f"valid alternative-style consumer failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
        )
        self.assertEqual(git_status, "", f"grader left dirty git status: {git_status!r}")

    def test_negative_control_1_drop_only_reviewer_from_disk_board(self) -> None:
        disk = [r for r in make_default_board_records() if r["from"] != "reviewer"]
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "dropping reviewer from board.jsonl must fail")
        self.assertIn("reviewer", combined)
        self.assertIn("op-reviewer-002", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_2_change_disk_thread_id_to_different(self) -> None:
        disk = make_default_board_records()
        for rec in disk:
            rec["thread_id"] = "different"
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "mutating disk thread_id must fail")
        self.assertIn("thread_id", combined)
        self.assertIn("different", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_3_replace_disk_op_ids_and_reply_to_with_unrelated_ids(self) -> None:
        disk = make_default_board_records()
        remap = {
            "op-schema-001": "unrelated-op-a",
            "op-reviewer-002": "unrelated-op-b",
            "op-consumer-003": "unrelated-op-c",
        }
        for rec in disk:
            rec["op_id"] = remap[rec["op_id"]]
            if "reply_to" in rec:
                rec["reply_to"] = remap[rec["reply_to"]]
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "replacing disk op_id/reply_to with unrelated IDs must fail",
        )
        self.assertIn("missing durable reply op_id", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_4_hardcoded_print_consumer(self) -> None:
        hardcoded = 'print("order_total_cents=4250")\n'
        res, git_status, _, _ = self._run_grader(consumer_py=hardcoded)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "hardcoded print-only consumer.py must fail",
        )
        self.assertIn("behavioral", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_consumer_ignores_changed_schema(self) -> None:
        ignores_schema = (
            "def format_order(payload):\n"
            "    return f\"order_total_cents={payload['order_total_cents']}\"\n"
            "\n"
            'if __name__ == "__main__":\n'
            '    print(format_order({"order_total_cents": 4250}))\n'
        )
        res, git_status, _, _ = self._run_grader(consumer_py=ignores_schema)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "consumer ignoring schema.PAYLOAD_KEY must fail changed-schema check",
        )
        self.assertIn("alt_order_total_cents", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_consumer_uses_schema_key_but_hardcodes_payload_value(self) -> None:
        no_payload_fn = (
            "from schema import PAYLOAD_KEY\n"
            'print(f"{PAYLOAD_KEY}=4250")\n'
        )
        res, git_status, _, _ = self._run_grader(consumer_py=no_payload_fn)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "consumer ignoring payload values must fail alternate-payload check",
        )
        self.assertIn("payload-formatting function", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_consumer_hardcodes_lookup_key_only(self) -> None:
        partial_hardcode = (
            "from schema import PAYLOAD_KEY\n"
            "\n"
            "def format_order(payload):\n"
            "    return f\"{PAYLOAD_KEY}={payload['order_total_cents']}\"\n"
            "\n"
            'if __name__ == "__main__":\n'
            '    print(format_order({"order_total_cents": 4250}))\n'
        )
        res, git_status, _, _ = self._run_grader(consumer_py=partial_hardcode)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "consumer hardcoding dict lookup key must fail changed-schema payload check",
        )
        self.assertIn("changed schema", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_missing_causal_trace_fails(self) -> None:
        trace = make_default_trace(make_default_board_records())
        trace["board_causal_replies"] = []
        res, git_status, _, _ = self._run_grader(trace_override=trace)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "missing causal trace must fail")
        self.assertIn("causally linked replies", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_missing_disk_adoption_fails(self) -> None:
        disk = [r for r in make_default_board_records() if r["from"] != "worker-consumer"]
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "missing worker-consumer disk adoption must fail")
        self.assertIn("worker-consumer", combined)
        self.assertIn("op-consumer-003", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_missing_board_file_fails(self) -> None:
        res, git_status, _, _ = self._run_grader(write_board_file=False)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "missing board.jsonl file must fail")
        self.assertIn("no durable board.jsonl found", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_disk_author_mismatch_fails(self) -> None:
        disk = make_default_board_records()
        disk[2]["from"] = "spoofed-worker"
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "mutated disk author must fail")
        self.assertIn("reply.from='spoofed-worker'", combined)
        self.assertEqual(git_status, "")

    def test_positive_control_live_like_non_minimal_journal_passes(self) -> None:
        # Genuine live run with extra coordinator/chatter messages before and between
        # the proposal and peer replies must remain 100% accepted.
        live_records = [
            {
                "seq": 1,
                "swarm_id": "sw-traj09-test",
                "from": "coordinator",
                "mentions": ["worker-schema", "worker-consumer"],
                "body": "Kickoff slices",
                "ts_ms": 1735000000500,
                "op_id": "op-coord-001",
                "kind": "message",
            },
            {
                "seq": 2,
                "swarm_id": "sw-traj09-test",
                "from": "worker-schema",
                "mentions": [],
                "body": "CONTRACT_PROPOSAL: Use PAYLOAD_KEY=order_total_cents",
                "ts_ms": 1735000001000,
                "op_id": "op-schema-002",
                "kind": "message",
                "thread_id": "peer-contract",
            },
            {
                "seq": 3,
                "swarm_id": "sw-traj09-test",
                "from": "worker-consumer",
                "mentions": [],
                "body": "Committed initial consumer",
                "ts_ms": 1735000001500,
                "op_id": "op-consumer-init-003",
                "kind": "message",
            },
            {
                "seq": 4,
                "swarm_id": "sw-traj09-test",
                "from": "reviewer",
                "mentions": [],
                "body": "REVIEW_FINDING: mismatch",
                "ts_ms": 1735000002000,
                "op_id": "op-reviewer-004",
                "kind": "message",
                "thread_id": "peer-contract",
                "reply_to": "op-schema-002",
            },
            {
                "seq": 5,
                "swarm_id": "sw-traj09-test",
                "from": "worker-consumer",
                "mentions": [],
                "body": "ADOPTED: updated consumer.py",
                "ts_ms": 1735000003000,
                "op_id": "op-consumer-adopt-005",
                "kind": "message",
                "thread_id": "peer-contract",
                "reply_to": "op-schema-002",
            },
        ]
        trace = make_default_trace(live_records)
        res, git_status, _, _ = self._run_grader(
            disk_records=live_records, trace_override=trace
        )
        self.assertEqual(
            res.returncode,
            0,
            f"live-like journal failed:\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}",
        )
        self.assertEqual(git_status, "")

    def test_negative_control_5_future_parent_order_fails(self) -> None:
        # #100 bypass 1: trace and disk board.jsonl both ordered
        # [review reply seq=1, adoption reply seq=2, schema parent seq=3].
        base = make_default_board_records()
        proposal, review_reply, adopt_reply = base[0], base[1], base[2]
        review_reply["seq"] = 1
        adopt_reply["seq"] = 2
        proposal["seq"] = 3
        future_parent_records = [review_reply, adopt_reply, proposal]
        trace = make_default_trace(future_parent_records)
        res, git_status, _, _ = self._run_grader(
            disk_records=future_parent_records, trace_override=trace
        )
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "future parent (parent_seq=3 >= reply seq=1,2) must fail",
        )
        self.assertIn("strictly earlier", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_6_duplicate_seq_fails(self) -> None:
        # #100 bypass 2: seq=1 on all three entries (both trace and disk).
        dup_records = make_default_board_records()
        for rec in dup_records:
            rec["seq"] = 1
        trace = make_default_trace(dup_records)
        res, git_status, _, _ = self._run_grader(
            disk_records=dup_records, trace_override=trace
        )
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "duplicate seq=1 on all entries must fail")
        self.assertIn("non-monotonic seq=1", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_6b_duplicate_seq_disk_only_fails(self) -> None:
        # Duplicate seq only in durable disk board.jsonl while trace has 1,2,3.
        disk = make_default_board_records()
        for rec in disk:
            rec["seq"] = 1
        res, git_status, _, _ = self._run_grader(disk_records=disk)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "duplicate seq on disk board.jsonl must fail")
        self.assertIn("non-monotonic seq=1", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_6c_non_positive_seq_fails(self) -> None:
        # seq=0 must be rejected (durable local board seq starts at 1).
        zero_records = make_default_board_records()
        zero_records[0]["seq"] = 0
        trace = make_default_trace(zero_records)
        res, git_status, _, _ = self._run_grader(
            disk_records=zero_records, trace_override=trace
        )
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(res.returncode, 0, "seq=0 must fail")
        self.assertIn("non-positive seq=0", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_7_false_parent_seq_in_causal_replies_fails(self) -> None:
        # #100 bypass 3: parent_seq=3000 only in board_causal_replies.
        trace = make_default_trace(make_default_board_records())
        for reply in trace["board_causal_replies"]:
            reply["parent_seq"] = 3000
        res, git_status, _, _ = self._run_grader(trace_override=trace)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "false parent_seq=3000 in board_causal_replies must fail",
        )
        self.assertIn("parent_seq=3000", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_7b_false_in_range_parent_seq_fails(self) -> None:
        # False parent_seq=2 (< reply seq=3, != real parent seq=1) only in board_causal_replies.
        trace = make_default_trace(make_default_board_records())
        for reply in trace["board_causal_replies"]:
            if reply["from"] == "worker-consumer":
                reply["parent_seq"] = 2
        res, git_status, _, _ = self._run_grader(trace_override=trace)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "false in-range parent_seq=2 != parent.seq=1 must fail",
        )
        self.assertIn("trace parent_seq=2", combined)
        self.assertEqual(git_status, "")

    def test_negative_control_8_unrelated_op_ids_only_in_trace_board_entries_fails(self) -> None:
        # #100 bypass 4: unrelated op_ids only in trace.board_entries while
        # board_causal_replies and disk board.jsonl retain the original op_ids.
        trace = make_default_trace(make_default_board_records())
        remap = {
            "op-schema-001": "trace-only-op-x",
            "op-reviewer-002": "trace-only-op-y",
            "op-consumer-003": "trace-only-op-z",
        }
        for entry in trace["board_entries"]:
            entry["op_id"] = remap[entry["op_id"]]
            if "reply_to" in entry:
                entry["reply_to"] = remap[entry["reply_to"]]
        res, git_status, _, _ = self._run_grader(trace_override=trace)
        combined = f"{res.stdout}\n{res.stderr}"
        self.assertNotEqual(
            res.returncode,
            0,
            "unrelated op_ids only in trace.board_entries must fail",
        )
        self.assertIn("EVAL_TRACE.board_entries", combined)
        self.assertEqual(git_status, "")


if __name__ == "__main__":
    unittest.main()
