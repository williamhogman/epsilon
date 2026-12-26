"""Compare streamed events with ordered assistant parts in the offline Harbor fixture."""

import unittest

from evals.benchmarks._epsilon import read_run
from evals.benchmarks.test_harbor import PROMPT, encode, trace

TEXT = "turn_text_delta"
THOUGHT = "thought_delta"
OK = {"kind": "text", "text": "ok"}


def replace_turn(frames, key, parts, deltas):
    events = [row["event"] for row in frames[:-1]]
    end = next(i for i, event in enumerate(events) if event.get("entry", {}).get("id") == key)
    start = max(i for i in range(end) if events[i]["type"] == "turn_started")
    events[end]["entry"]["kind"]["parts"] = parts
    frames[start + 1 : end] = [
        {
            "scope": frames[end]["scope"],
            "event": {"session_id": events[end]["session_id"], "type": name, "delta": chunk},
        }
        for name, chunk in deltas
    ]
    # Keep envelope ordering valid even when dropping or adding a delta.
    for seq, row in enumerate(frames[:-1], 1):
        row["seq"] = seq


def tool_turn():
    frames = trace(tool=True)
    call = next(row["event"]["call"] for row in frames[:-1] if row["event"]["type"] == "tool_started")
    return frames, dict(kind="tool_call", **call)


class TurnDeltas(unittest.TestCase):
    def test_fragmented_unicode_and_adjacent_signed_thoughts(self):
        frames = trace()
        parts = [
            {"kind": "thought", "text": "a\nb"},
            {"kind": "thought", "text": "", "thought_signature": "opaque"},
            {"kind": "thought", "text": "c", "thought_signature": "another"},
            {"kind": "thought", "text": "d"},
            {"kind": "text", "text": " 👩‍🔬e\u0301\r\n"},
        ]
        deltas = [(THOUGHT, s) for s in ("a", "\nb", "", "c", "d")]
        deltas += [(TEXT, s) for s in (" ", "👩", "\u200d", "🔬e", "\u0301", "\r\n")]
        replace_turn(frames, "final", parts, deltas)
        self.assertEqual(read_run(encode(frames), PROMPT), read_run(encode(trace()), PROMPT))
        del frames[-1]["summary"]["total_usage"]
        self.assertIsNone(read_run(encode(frames), PROMPT)["total_tokens"])

    def test_missing_extra_changed_reordered_or_retyped_events(self):
        parts = [{"kind": "thought", "text": "plan"}, OK]
        plan, answer = (THOUGHT, "plan"), (TEXT, "ok")
        for deltas in (
            [],
            [answer],
            [plan],
            [plan, answer, answer],
            [answer, plan],
            [plan, (TEXT, "ko")],
            [(THOUGHT, "edit"), answer],
            [(TEXT, "plan"), answer],
            [plan, (THOUGHT, "ok")],
            [plan, (TEXT, ""), answer],
            [plan, (TEXT, False)],
        ):
            frames = trace()
            replace_turn(frames, "final", parts, deltas)
            with self.subTest(deltas=deltas), self.assertRaisesRegex(ValueError, "delta"):
                read_run(encode(frames), PROMPT)

    def test_signed_thoughts_consume_one_whole_event_each(self):
        parts = [
            {"kind": "thought", "text": "a"},
            {"kind": "thought", "text": "bc", "thought_signature": "opaque"},
            {"kind": "thought", "text": "", "thought_signature": "another"},
            OK,
        ]
        for chunks in (("a", "b", "c", ""), ("ab", "c", ""), ("a", "bc"), ("a", "", "bc")):
            frames = trace()
            replace_turn(frames, "final", parts, [(THOUGHT, s) for s in chunks] + [(TEXT, "ok")])
            with self.subTest(chunks=chunks), self.assertRaisesRegex(ValueError, "delta"):
                read_run(encode(frames), PROMPT)

    def test_impossible_stored_parts(self):
        for parts, deltas in (
            ([dict(OK, thought_signature="opaque")], [(TEXT, "ok")]),
            ([{"kind": "thought", "text": ""}, OK], [(TEXT, "ok")]),
            (
                [{"kind": "thought", "text": "", "thought_signature": False}, OK],
                [(THOUGHT, ""), (TEXT, "ok")],
            ),
            ([dict(OK, text="o"), dict(OK, text="k")], [(TEXT, "o"), (TEXT, "k")]),
        ):
            frames = trace()
            replace_turn(frames, "final", parts, deltas)
            with self.subTest(parts=parts), self.assertRaises(ValueError):
                read_run(encode(frames), PROMPT)

    def test_whole_deltas_on_either_side_of_a_tool_call(self):
        frames, call = tool_turn()
        expected = read_run(encode(frames), PROMPT)
        parts = [dict(OK, text="a"), call, dict(OK, text="bc")]
        for chunks in (("a", "bc"), ("a", "b", "c")):
            replace_turn(frames, "before", parts, [(TEXT, s) for s in chunks])
            self.assertEqual(read_run(encode(frames), PROMPT), expected)
        for chunks in (("ab", "c"), ("abc",)):
            replace_turn(frames, "before", parts, [(TEXT, s) for s in chunks])
            with self.subTest(chunks=chunks), self.assertRaisesRegex(ValueError, "delta"):
                read_run(encode(frames), PROMPT)

    def test_same_content_moved_between_turns(self):
        frames, call = tool_turn()
        replace_turn(frames, "before", [call], [(TEXT, "o")])
        replace_turn(frames, "final", [OK], [(TEXT, "k")])
        with self.assertRaisesRegex(ValueError, "unexpected turn delta"):
            read_run(encode(frames), PROMPT)
