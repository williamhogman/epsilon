"""Stored tool records and their events in the offline Harbor stream."""

import unittest

from evals.benchmarks._epsilon import read_run
from evals.benchmarks.test_harbor import PROMPT, encode, trace


class ToolRecords(unittest.TestCase):
    def setUp(self):
        self.frames = trace(tool=True)
        events = [frame["event"] for frame in self.frames[:-1]]
        _, turn, self.stored, _ = (e["entry"]["kind"] for e in events if "entry" in e)
        self.part = turn["parts"][0]
        self.call = next(e["call"] for e in events if e["type"] == "tool_started")
        self.result = next(e["result"] for e in events if e["type"] == "tool_completed")
        # The fixture initially shares the arguments between the two records.
        self.call["arguments"] = self.call["arguments"].copy()

    def test_reordered_arguments_and_recovered_bash_error(self):
        self.part["arguments"]["background"] = False
        self.call["arguments"] = {"background": False, "command": "false"}
        self.assertEqual(read_run(encode(self.frames), PROMPT)["turns"], 2)

    def test_argument_types_and_array_order_must_match(self):
        for stored, started in (
            (False, 0),
            (1, True),
            ([{"kind": 1}], [{"kind": 1.0}]),
            ([1, 2], [2, 1]),
        ):
            self.part["arguments"]["value"] = stored
            self.call["arguments"]["value"] = started
            with self.subTest(started=started), self.assertRaisesRegex(ValueError, "inconsistent tool call"):
                read_run(encode(self.frames), PROMPT)

    def test_only_stored_records_have_outer_tags(self):
        self.call["kind"] = "tool_call"
        with self.assertRaisesRegex(ValueError, "inconsistent tool call"):
            read_run(encode(self.frames), PROMPT)
        del self.call["kind"]
        self.result["type"] = "tool_result"
        with self.assertRaisesRegex(ValueError, "inconsistent tool result"):
            read_run(encode(self.frames), PROMPT)

    def test_nested_result_types_must_match(self):
        self.stored["details"] = [{"type": False}]
        self.result["details"] = [{"type": 0}]
        with self.assertRaisesRegex(ValueError, "inconsistent tool result"):
            read_run(encode(self.frames), PROMPT)

    def test_matching_invalid_exit_codes_are_rejected(self):
        for code in (False, True, 1.0, "1", -(2**31) - 1, 2**31):
            self.stored["exit_code"] = self.result["exit_code"] = code
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, "inconsistent tool result"):
                read_run(encode(self.frames), PROMPT)

    def test_exit_code_presence_and_type_must_match(self):
        self.stored["exit_code"] = True
        with self.assertRaisesRegex(ValueError, "inconsistent tool result"):
            read_run(encode(self.frames), PROMPT)
        del self.stored["exit_code"]
        self.result["exit_code"] = None
        with self.assertRaisesRegex(ValueError, "inconsistent tool result"):
            read_run(encode(self.frames), PROMPT)

    def test_null_and_i32_exit_codes(self):
        for code in (None, -(2**31), 0, 2**31 - 1):
            self.stored["exit_code"] = self.result["exit_code"] = code
            with self.subTest(code=code):
                self.assertTrue(read_run(encode(self.frames), PROMPT)["accepted"])

    def test_view_image_without_exit_code_or_usage(self):
        for call in (self.part, self.call):
            call.update(tool="view_image", arguments={"path": "example.png"})
        for result in (self.stored, self.result):
            result.update(tool="view_image", is_error=False)
            del result["exit_code"]
        del self.frames[-1]["summary"]["total_usage"]
        self.assertIsNone(read_run(encode(self.frames), PROMPT)["total_tokens"])
