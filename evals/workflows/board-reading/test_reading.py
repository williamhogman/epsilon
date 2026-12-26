"""Offline checks for the proposed EXP-3b preflight."""

import json
import subprocess
import sys
import unittest
from dataclasses import replace

import reading


def byte_count(rows):
    # Object order has no effect on length. Include even the last line's LF.
    text = "".join(
        json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows
    )
    return len(text.encode("utf-8"))


class ReadingTest(unittest.TestCase):
    def test_index_hides_the_second_line(self):
        keep = reading.index(reading.fixture("Keep"))
        drop = reading.index(reading.fixture("Drop"))
        self.assertEqual(keep, drop)
        self.assertEqual([json.loads(row) for row in keep.splitlines()], [
            {"first": "CSV export", "from": "writer", "reply_to": None, "seq": 1},
            {"first": "Export check", "from": "reader", "reply_to": "op-header", "seq": 2},
            {"first": "Café labels", "from": "coordinator", "reply_to": None, "seq": 3},
            {"first": "CSV export", "from": "writer", "reply_to": None, "seq": 4},
        ])
        result = reading.report()
        self.assertTrue(result["identical_indexes"])
        self.assertEqual(result["keep"]["reply_body"], "Export check\nKeep the header row.")
        self.assertEqual(result["drop"]["reply_body"], "Export check\nDrop the header row.")
        self.assertIsNone(result["tool_truncations"])

    def test_full_typed_rows_on_every_read(self):
        for verb in ("Keep", "Drop"):
            messages = reading.fixture(verb)
            rows = [m.entry() for m in messages]
            pair = [rows[3], rows[1]]
            self.assertEqual(pair[0], {
                "seq": 4, "from": "writer", "swarm_id": "csv", "mentions": [],
                "body": "CSV export\nKeep the header row.", "ts_ms": 0,
                "thread_id": "export", "is_resolved": False, "op_id": "op-header",
            })
            index = [
                {"seq": r["seq"], "from": r["from"], "reply_to": r.get("reply_to"),
                 "first": r["body"].split("\n")[0]} for r in rows
            ]
            result = reading.report()[verb.lower()]
            self.assertEqual(result["full_bytes"], byte_count(rows))
            self.assertEqual(result["index_bytes"], byte_count(index))
            once, twice = result["reads"]
            for count, read, follow_up in ((1, once, pair), (2, twice, pair + pair)):
                total = byte_count(index + follow_up)
                self.assertEqual(read, {
                    "follow_up_reads": count, "follow_up_bytes": byte_count(follow_up),
                    "indexed_bytes": total, "bytes_saved": byte_count(rows) - total,
                })
            self.assertGreater(once["bytes_saved"], 0)
            self.assertLess(twice["bytes_saved"], 0)

    def test_local_order_and_large_sequences_do_not_select_the_parent(self):
        old, reply, labels, parent = reading.fixture("Drop")
        last = 2**64 - 1
        rows = (old, replace(reply, seq=last - 1), labels, replace(parent, seq=last))
        result = reading.compare(rows, last - 1)
        self.assertEqual(result, reading.compare(tuple(reversed(rows)), last - 1))
        self.assertEqual((result["parent_seq"], result["reply_seq"]), (last, last - 1))
        self.assertIn(str(last - 1).encode(), reading.index(rows))

    def test_missing_ambiguous_or_self_links_have_no_comparison(self):
        old, reply, _, parent = reading.fixture("Keep")
        for rows in (
            (old, parent), (old, reply), (replace(reply, reply_to=None), parent),
            (replace(reply, reply_to="OP-HEADER"), parent),
            (replace(reply, reply_to=reply.op_id), parent),
            (replace(reply, op_id=None), parent), (reply, replace(parent, op_id=None)),
            (reply, parent, replace(old, op_id=parent.op_id)),
            (reply, parent, replace(old, op_id=reply.op_id)),
        ):
            with self.subTest(rows=rows):
                self.assertIsNone(reading.compare(rows, reply.seq))

    def test_invalid_fixtures_stop(self):
        rows = reading.fixture("Drop")
        for value in (True, 0, -1, 2**64, 2.0, "2", None):
            with self.subTest(seq=value):
                with self.assertRaises(ValueError):
                    reading.compare(rows, value)
                with self.assertRaises(ValueError):
                    replace(rows[0], seq=value)
        for change in (
            {"swarm_id": "other"}, {"body": None}, {"sender": ""},
            {"op_id": " "}, {"reply_to": True}, {"reply_to": "op\nheader"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(rows[0], **change)
        with self.assertRaises(ValueError):
            reading.compare(rows + rows[:1], 2)
        with self.assertRaises(ValueError):
            reading.compare((), 2)

    def test_no_arguments_or_stdin_and_canonical_stdout(self):
        command = [sys.executable, "-IBS", reading.__file__]
        result = subprocess.run(command, input=b"ignored", capture_output=True, check=True)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout, reading.line(reading.report()))
        self.assertEqual(reading.line({"z": "é\n", "a": 0}), '{"a":0,"z":"é\\n"}\n'.encode())
        invalid = subprocess.run(command + ["--live"], capture_output=True)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertEqual(invalid.stdout, b"")
