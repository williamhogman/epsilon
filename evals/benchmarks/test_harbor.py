"""Offline Harbor boundary tests. No Harbor install, daemon, or provider required."""

import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from evals.benchmarks._epsilon import read_run

PROMPT = "Reply with 'ok'."
USAGE = {
    "prompt_tokens": 140,
    "cached_tokens": 0,
    "thought_tokens": 0,
    "output_tokens": 7,
    "total_tokens": 147,
}


def trace(sid="sess-current", tool=False):
    frames = []

    def emit(event, **fields):
        frames.append(
            {
                "seq": len(frames) + 1,
                "scope": {"kind": "session", "id": sid},
                "event": dict(type=event, session_id=sid, **fields),
            }
        )

    def append(key, parent, kind, **fields):
        entry = {"id": key, "parent_id": parent, "ts_ms": 0, "kind": dict(type=kind, **fields)}
        emit("session_entry_appended", entry=entry)

    def turn(parent, key, part):
        emit("session_state_changed", state="streaming")
        emit("turn_started", turn_entry_id=parent)
        if part["kind"] == "text":
            emit("turn_text_delta", delta=part["text"])
        append(key, parent, "assistant_turn", parts=[part], usage=USAGE.copy(), finish_reason="completed")
        emit("turn_completed", entry_id=key, usage=USAGE.copy())

    append("prompt", "root", "user_message", text=PROMPT, mode="normal")
    if tool:
        call = {"id": "tool", "tool": "bash", "arguments": {"command": "false"}}
        result = {
            "call_id": "tool",
            "tool": "bash",
            "skipped": False,
            "output": "",
            "is_error": True,
            "exit_code": 1,
        }
        turn("prompt", "before", dict(kind="tool_call", **call))
        emit("session_state_changed", state="running_tool")
        emit("tool_started", call=call)
        append("result", "before", "tool_result", **result)
        emit("tool_completed", result=result)
    turn("result" if tool else "prompt", "final", {"kind": "text", "text": "ok"})
    emit("session_state_changed", state="idle")
    count = 2 if tool else 1
    summary = {
        "model_turns": count,
        "tool_calls_executed": int(tool),
        "tool_calls_skipped": 0,
        "cancelled": False,
        "final_state": "idle",
        "total_usage": {k: count * v for k, v in USAGE.items()},
    }
    return frames + [
        {"session_id": sid, "accepted": True, "was_running": False, "mode": "normal", "summary": summary}
    ]


def encode(frames):
    return b"".join(json.dumps(f).encode() + b"\n" for f in frames)


class Evidence(unittest.TestCase):
    def test_completed_prompt_including_recovered_tool_error(self):
        for tool in (True, False):
            result = read_run(encode(trace(tool=tool)), PROMPT)
            self.assertEqual(result["total_tokens"], 294 if tool else 147)
            self.assertEqual(result["turns"], 2 if tool else 1)

    def test_no_usage_stays_unknown(self):
        for missing in ("summary", "turn"):
            frames = trace()
            if missing == "summary":
                del frames[-1]["summary"]["total_usage"]
            else:
                del frames[-4]["event"]["entry"]["kind"]["usage"]
                del frames[-3]["event"]["usage"]
                frames[-1]["summary"]["total_usage"] = dict.fromkeys(USAGE, 0)
            self.assertIsNone(read_run(encode(frames), PROMPT).get("total_tokens"))

    def test_bad_terminal_or_sequence(self):
        mutations = [
            lambda f: f[-1].pop("accepted"),
            *(lambda f, value=value: f[-1].update(accepted=value) for value in (False, None, 1, "true")),
            lambda f: f[-1].update(was_running=True),
            lambda f: f[-1].update(session_id="sess-other"),
            lambda f: f[-1].update(error="interrupted"),
            lambda f: f[-1]["summary"].update(cancelled=True),
            lambda f: f[-1]["summary"].update(final_state="running_tool"),
            lambda f: f[-1]["summary"].update(model_turns=True),
            lambda f: f[-1]["summary"]["total_usage"].update(cached_tokens=-1),
            lambda f: f[-1]["summary"]["total_usage"].update(prompt_tokens=141, total_tokens=148),
            lambda f: f[-2]["event"].update(type="turn_error", message="aborted"),
            lambda f: f[-3]["event"].update(entry_id="different"),
            lambda f: f[-4]["event"]["entry"]["kind"].update(finish_reason="incomplete"),
            lambda f: f[0]["event"]["entry"]["kind"].update(text="wrong prompt"),
            lambda f: f[0]["scope"].update(id="sess-other"),
            lambda f: f.pop(2),
            lambda f: f.append(f[-1]),
            lambda f: f.reverse(),
        ]
        for index, mutate in enumerate(mutations):
            frames = trace()
            mutate(frames)
            with self.subTest(case=index), self.assertRaises(ValueError):
                read_run(encode(frames), PROMPT)

    def test_strict_jsonl(self):
        raw = encode(trace())
        duplicate = raw.replace(b'"accepted": true', b'"accepted":false,"accepted":true')
        for data in (
            b"",
            b"bad\n",
            b"{}\n",
            b"null\n",
            raw[:-1],
            raw + b"\n",
            b"bad\n" + raw,
            raw + b"{}\n",
            duplicate,
            raw.replace(b"147", b"NaN"),
            raw.replace(b"ok", b"\xff"),
        ):
            with self.assertRaises(ValueError):
                read_run(data, PROMPT)


class FakeEnvironment:
    def __init__(self, mode):
        self.mode = mode
        self.raw = encode(trace())

    async def exec(self, *, command, cwd, timeout_sec):
        self.attempt = re.search(r"mkdir /tmp/epsilon-([0-9a-f]+)", command)[1]
        challenge = self.attempt if self.mode != "replay" else "previous"
        digest = hashlib.sha256(challenge.encode() + b"\n" + self.raw).hexdigest()
        return SimpleNamespace(return_code=1 if self.mode == "exit" else 0, stdout=digest + "\n")

    async def download_file(self, source, target):
        if source != f"/tmp/epsilon-{self.attempt}/epsilon-run.jsonl" or target.exists():
            raise AssertionError("unexpected transfer path")
        if self.mode == "missing":
            return
        if self.mode == "symlink":
            target.symlink_to("prior")
            return
        target.write_bytes(
            {"stale": encode(trace("sess-prior")), "partial": self.raw[:-1]}.get(self.mode, self.raw)
        )
        if self.mode == "error":
            raise OSError("interrupted after write")
        if self.mode == "failed":
            return False


class Transfer(unittest.IsolatedAsyncioTestCase):
    async def test_attempt_binding_and_failure_cleanup(self):
        class Base:
            def __init__(self, logs_dir, model_name):
                self.logs_dir = logs_dir

            def render_instruction(self, text):
                return text

        shim = SimpleNamespace(BaseInstalledAgent=Base)
        with tempfile.TemporaryDirectory() as temp:
            logs = Path(temp)
            (logs / "epsilon-run.jsonl").write_bytes(encode(trace("sess-prior")))
            with (
                patch.dict(sys.modules, {"harbor.agents.installed.base": shim}),
                patch("importlib.metadata.version", return_value="0.24.0"),
            ):
                from evals.benchmarks.epsilon_agent import EpsilonAgent

                agent = EpsilonAgent(logs, "gpt-5", mock_port=1, max_tokens=147, agent_timeout_sec=1)
            context = SimpleNamespace()
            env = FakeEnvironment("good")
            await agent.run(PROMPT, env, context)
            result = context.metadata["epsilon_telemetry"]
            self.assertEqual((logs / result["log"]).read_bytes(), env.raw)
            self.assertEqual(
                (context.n_input_tokens, context.n_output_tokens, context.cost_usd), (140, 7, None)
            )
            for mode in ("error", "failed", "missing", "partial", "exit", "stale", "symlink", "replay"):
                with self.subTest(mode=mode), self.assertRaises((OSError, ValueError)):
                    await agent.run(PROMPT, FakeEnvironment(mode), context)
                self.assertIsNone(context.metadata)
                self.assertIsNone(context.n_input_tokens)
            self.assertEqual(len(list(logs.glob("*/epsilon-run.jsonl"))), 1)
