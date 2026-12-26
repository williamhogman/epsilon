"""Decode the narrow normal-prompt stream exercised by the offline Harbor probe."""

from __future__ import annotations

import json
from collections import deque

from ._json import decode, require


def _counter(value):
    return type(value) is int and 0 <= value < 2**64


def _exit_code(value):
    return value is None or (type(value) is int and -(2**31) <= value < 2**31)


def _matches_record(stored, tag, event):
    # Only the stored record is tagged. Sorted JSON distinguishes false, 0
    # and 0.0 even in nested values while ignoring object field order.
    payload = {key: value for key, value in stored.items() if key != tag}
    return json.dumps(payload, sort_keys=True) == json.dumps(event, sort_keys=True)


def _check_deltas(parts, deltas):
    def next_delta(name):
        require(deltas and deltas[0]["type"] == name, f"expected {name}")
        return deltas.popleft()["delta"]

    # The Agent loop coalesces only adjacent unsigned deltas of the same kind.
    # Consume whole events so a fragment cannot span a tool or signature.
    previous_unsigned = None
    for part in parts:
        kind = part["kind"]
        if kind == "tool_call":
            previous_unsigned = None
            continue
        text = part["text"]
        if "thought_signature" in part:
            signature = part["thought_signature"]
            require(
                kind == "thought" and isinstance(signature, str) and signature.strip(),
                "invalid thought signature",
            )
            # Responses emits a separate, possibly empty, delta for a signed thought.
            require(next_delta("thought_delta") == text, "inconsistent signed thought delta")
            previous_unsigned = None
            continue

        require(text and kind != previous_unsigned, "invalid unsigned assistant part")
        previous_unsigned = kind
        name = "turn_text_delta" if kind == "text" else "thought_delta"
        offset = 0
        while offset < len(text):
            chunk = next_delta(name)
            require(chunk and text.startswith(chunk, offset), "inconsistent turn delta")
            offset += len(chunk)
    require(not deltas, "unexpected turn delta")


def _usage(value):
    if value is None:
        return None
    fields = {"prompt_tokens", "cached_tokens", "output_tokens", "thought_tokens", "total_tokens"}
    require(
        isinstance(value, dict) and set(value) == fields and all(map(_counter, value.values())),
        "invalid usage",
    )
    require(
        value["cached_tokens"] <= value["prompt_tokens"]
        and value["thought_tokens"] <= value["output_tokens"]
        and value["total_tokens"] == value["prompt_tokens"] + value["output_tokens"],
        "inconsistent Responses usage",
    )
    return value


def read_run(raw: bytes, instruction: str) -> dict:
    require(raw.endswith(b"\n"), "incomplete CLI log")
    frames = [decode(line) for line in raw[:-1].split(b"\n")]
    final = frames.pop()
    require(
        set(final) == {"accepted", "was_running", "mode", "session_id", "summary"}
        and final["accepted"] is True
        and final["was_running"] is False
        and final["mode"] == "normal",
        "expected a single accepted fresh prompt",
    )
    sid, summary = final["session_id"], final["summary"]
    require(
        isinstance(sid, str) and sid and sid == sid.strip() and isinstance(summary, dict), "invalid session"
    )
    counts = {"model_turns", "tool_calls_executed", "tool_calls_skipped"}
    require(
        set(summary) - {"total_usage"} == counts | {"cancelled", "final_state"}
        and all(_counter(summary[key]) for key in counts)
        and summary["cancelled"] is False
        and summary["final_state"] == "idle"
        and summary["tool_calls_skipped"] == 0,
        "invalid or interrupted completion",
    )

    events = deque()
    for seq, frame in enumerate(frames, 1):
        event = frame.get("event")
        require(
            set(frame) == {"seq", "scope", "event"}
            and type(frame["seq"]) is int
            and frame["seq"] == seq
            and frame["scope"] == {"kind": "session", "id": sid}
            and isinstance(event, dict)
            and event.get("session_id") == sid,
            "invalid event envelope or sequence",
        )
        events.append(event)

    def take(name, *fields, optional=()):
        require(events, f"missing {name}")
        event = events.popleft()
        require(
            event.get("type") == name and set(event).difference(optional) == {"session_id", "type", *fields},
            f"expected {name}",
        )
        return event

    def state(name):
        require(take("session_state_changed", "state")["state"] == name, f"expected {name}")

    ids = set()

    def entry(kind, parent=None):
        value = take("session_entry_appended", "entry")["entry"]
        require(
            isinstance(value, dict)
            and isinstance(value.get("kind"), dict)
            and value["kind"].get("type") == kind,
            f"expected {kind}",
        )
        key = value.get("id")
        require(isinstance(key, str) and key and key not in ids, "invalid entry ID")
        require(parent is None or value.get("parent_id") == parent, "broken entry chain")
        ids.add(key)
        return key, value["kind"]

    head, user = entry("user_message")
    require(user == {"type": "user_message", "text": instruction, "mode": "normal"}, "wrong prompt")
    turns = []
    calls = set()
    while True:
        state("streaming")
        require(take("turn_started", "turn_entry_id")["turn_entry_id"] == head, "wrong turn")
        deltas = deque()
        while events and events[0].get("type") in ("thought_delta", "turn_text_delta"):
            delta = take(events[0]["type"], "delta")
            require(isinstance(delta["delta"], str), "invalid delta")
            deltas.append(delta)
        head, turn = entry("assistant_turn", head)
        parts = turn.get("parts")
        require(
            set(turn) - {"usage"} == {"type", "parts", "finish_reason"}
            and turn["finish_reason"] == "completed"
            and isinstance(parts, list)
            and all(
                isinstance(p, dict)
                and (
                    p.get("kind") == "tool_call"
                    or (p.get("kind") in ("text", "thought") and isinstance(p.get("text"), str))
                )
                for p in parts
            ),
            "incomplete assistant turn",
        )
        _check_deltas(parts, deltas)
        done = take("turn_completed", "entry_id", optional=("usage",))
        usage = _usage(done.get("usage"))
        require(
            done["entry_id"] == head and usage == _usage(turn.get("usage")), "conflicting turn completion"
        )
        turns.append(usage)
        tools = [part for part in parts if part["kind"] == "tool_call"]
        if not tools:
            require(any(p["kind"] == "text" and p["text"].strip() for p in parts), "no final response")
            break
        state("running_tool")
        for part in tools:
            call = take("tool_started", "call")["call"]
            key = part.get("id")
            require(
                isinstance(key, str)
                and key
                and key not in calls
                and isinstance(call, dict)
                and call.get("tool") in ("bash", "view_image")
                and isinstance(call.get("arguments"), dict)
                and _matches_record(part, "kind", call),
                "inconsistent tool call",
            )
            calls.add(key)
            while events and events[0].get("type") == "bash_output_chunk":
                chunk = take("bash_output_chunk", "call_id", "channel", "chunk")
                require(
                    chunk["call_id"] == key
                    and chunk["channel"] in ("stdout", "stderr")
                    and isinstance(chunk["chunk"], str),
                    "invalid output",
                )
            head, stored = entry("tool_result", head)
            result = take("tool_completed", "result")["result"]
            require(
                isinstance(result, dict)
                and result.get("call_id") == key
                and result.get("tool") == call.get("tool")
                and result.get("skipped") is False
                and isinstance(result.get("is_error"), bool)
                and isinstance(result.get("output"), str)
                and _exit_code(result.get("exit_code"))
                and _matches_record(stored, "type", result),
                "inconsistent tool result",
            )

    # The CLI drains through TurnCompleted. The last state notification can race
    # the RPC response, which itself must report idle.
    if events:
        state("idle")
    require(
        not events and len(turns) == summary["model_turns"] and len(calls) == summary["tool_calls_executed"],
        "conflicting event totals",
    )
    total = _usage(summary.get("total_usage"))
    if total is not None:
        require(
            all(sum(turn[k] for turn in turns if turn) == n for k, n in total.items()),
            "usage differs from completed turns",
        )
    if None in turns:
        total = None  # The daemon sums only turns with usage, possibly yielding zero.
    return {"session_id": sid, "turns": len(turns), "accepted": True, **(total or {"total_tokens": None})}
