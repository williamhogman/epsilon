"""Harbor 0.24.0 installed agent for an offline loopback Responses fixture."""

from __future__ import annotations

import hashlib
import shlex
import stat
import tempfile
import uuid
from importlib.metadata import version
from pathlib import Path

from harbor.agents.installed.base import BaseInstalledAgent

from ._epsilon import read_run
from ._json import require


class EpsilonAgent(BaseInstalledAgent):
    @staticmethod
    def name():
        return "epsilon-offline"

    def __init__(
        self,
        logs_dir: Path,
        model_name: str,
        *,
        mock_port: int,
        max_tokens: int,
        agent_timeout_sec: int,
        **kwargs,
    ):
        require(version("harbor") == "0.24.0", "unsupported Harbor version")
        require(model_name == "gpt-5" and not kwargs.get("extra_env"), "offline fixture only")
        require(type(mock_port) is int and 0 < mock_port <= 65535, "invalid fixture port")
        require(type(max_tokens) is int and 0 < max_tokens < 2**64, "invalid token cap")
        require(type(agent_timeout_sec) is int and agent_timeout_sec > 0, "invalid timeout")
        super().__init__(logs_dir=logs_dir, model_name=model_name, **kwargs)
        self.port = mock_port
        self.max_tokens = max_tokens
        self.timeout = agent_timeout_sec

    async def install(self, environment):
        await self.exec_as_agent(environment, "test -x /opt/epsilon/bin/epsilon && test -d /app")

    async def run(self, instruction, environment, context):
        context.n_input_tokens = context.n_output_tokens = context.n_cache_tokens = None
        context.cost_usd = context.model_usage = context.rollout_details = context.metadata = None
        prompt = self.render_instruction(instruction)
        require(isinstance(prompt, str) and prompt.strip(), "empty prompt")
        attempt = uuid.uuid4().hex
        home = f"/tmp/epsilon-{attempt}"
        source = f"{home}/epsilon-run.jsonl"
        # Hash the actual stdout stream with this challenge, independently of
        # the file transfer. pipefail covers the CLI and every pipeline stage.
        command = f"""
set -euo pipefail
umask 077
export PATH=/usr/bin:/bin
for path in /tests /solution /app/solution/solve.sh /app/tests/grader.py; do
    test ! -e "$path" && test ! -L "$path" || exit 1
done
mkdir {home}
eps() {{
    env -i PATH=/opt/epsilon/bin:/usr/bin:/bin HOME={home} EPSILON_HOME={home} \\
        OPENAI_API_KEY=offline-fixture OPENAI_BASE_URL=http://127.0.0.1:{self.port} \\
        /opt/epsilon/bin/epsilon --local "$@"
}}
eps project create benchmark --repo /app --direnv off --reflect off --model gpt-5 --max-tokens {self.max_tokens} >/dev/null
trap 'eps --no-autostart daemon stop >/dev/null' EXIT
receipt=$(eps run --json --cwd /app --model gpt-5 --direnv off -- {shlex.quote(prompt)} \\
    | tee {source} | {{ printf '%s\\n' {attempt}; cat; }} | sha256sum)
printf '%s\\n' "${{receipt%% *}}"
"""
        result = await environment.exec(command=command, cwd="/app", timeout_sec=self.timeout)
        require(type(result.return_code) is int and result.return_code == 0, "Epsilon invocation failed")
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "epsilon-run.jsonl"
            transfer = await environment.download_file(source, path)
            require(transfer is None, "unexpected transfer result")
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "invalid transfer")
            raw = path.read_bytes()
        digest = hashlib.sha256(attempt.encode() + b"\n" + raw).hexdigest()
        require(result.stdout == digest + "\n", "log does not match invocation")
        telemetry = read_run(raw, prompt)
        target = self.logs_dir / attempt
        target.mkdir(mode=0o700)
        (target / path.name).write_bytes(raw)
        telemetry["log"] = f"{attempt}/{path.name}"
        context.n_input_tokens = telemetry.get("prompt_tokens")
        context.n_output_tokens = telemetry.get("output_tokens")
        context.n_cache_tokens = telemetry.get("cached_tokens")
        context.metadata = {"epsilon_telemetry": telemetry}
