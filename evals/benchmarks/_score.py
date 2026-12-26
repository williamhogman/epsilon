"""Private subprocess entry point. Use programbench.score_run for admission."""

import json
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

# Both pinned Evaluators permit these setup steps to fail. run_tests can
# also exit with 1 on an ordinary assertion failure.
_OPTIONAL = {"remove_hashed_files", "install_rerunfailures", "patch_timeout_method"}
_SETUP = {
    "wipe_workspace",
    "clear_stale_executable",
    "seed_git",
    "compile",
    "copy_executable",
    "hash_executable",
    "restore_executable",
    "verify_executable_hash",
    "clean_stale_results",
    "install_pytest_timeout_retry",
}
_FIELDS = {"step", "branch", "command", "wall_time", "output", "returncode", "exception_info"}


def _reports(result):
    """Select one successful receipt per branch. Upstream replay keeps the last."""
    reports = {}
    pending = None
    executable_hash = getattr(result, "executable_hash", None)
    for entry in result.log:
        step, code, output = entry.get("step"), entry.get("returncode"), entry.get("output")
        if entry.keys() - _FIELDS or type(code) is not int or not isinstance(output, str):
            raise ValueError("invalid log entry")
        if entry.get("exception_info") not in (None, ""):
            raise ValueError("log contains an error")
        if step == "results_read":
            branch = entry.get("branch")
            if code or branch not in result.test_branches or branch in reports:
                raise ValueError("failed, unexpected or duplicate results_read")
            reports[branch] = (output, pending)
            pending = None
        elif pending is not None or "branch" in entry:
            raise ValueError("ambiguous test attempt")
        elif step == "run_tests" and code in (0, 1):
            pending = code
        elif step not in _OPTIONAL and (step not in _SETUP or code):
            raise ValueError("unknown or failed evaluation step")
        elif step in ("hash_executable", "verify_executable_hash"):
            # A resumed batch keeps both logs but only the latest executable_hash.
            # Both pins read the first token of sha256sum, before the path and stderr.
            fields = output.split(maxsplit=1)
            if not fields or (executable_hash is not None and fields[0] != executable_hash):
                raise ValueError("missing or inconsistent executable hash")
            executable_hash = fields[0]
    if pending is not None or set(reports) != set(result.test_branches):
        raise ValueError("missing results_read")
    return reports


_CHILDREN = {
    "testsuites": {"testsuite"},
    "testsuite": {"testcase", "properties", "system-out", "system-err"},
    "testcase": {"failure", "skipped", "properties", "system-out", "system-err"},
    "properties": {"property"},
}
_COUNTS = {"tests": "testcase", "failures": "failure", "errors": "error", "skipped": "skipped"}
_CASE_FIELDS = {"name", "classname", "time", "file", "line", "url"}


def _junit(xml):
    # The upstream parser can silently skip nameless cases, treat unknown
    # markers as passes and collapse repeated failures. Admit pytest XML only.
    if "<!DOCTYPE" in xml:
        raise ValueError("unexpected JUnit document type")
    root = ET.fromstring(xml)
    if root.tag not in ("testsuite", "testsuites"):
        raise ValueError("invalid JUnit suite")
    for node in root.iter():
        if any(t.tag not in _CHILDREN.get(node.tag, ()) or (t.tail or "").strip() for t in node):
            raise ValueError("unexpected JUnit entry")
        if node.tag in _CHILDREN and (node.text or "").strip():
            raise ValueError("unexpected JUnit text")
        if node.tag == "testcase":
            if not node.get("name") or node.attrib.keys() - _CASE_FIELDS:
                raise ValueError("invalid JUnit case")
            if sum(t.tag in ("failure", "skipped") for t in node) > 1:
                raise ValueError("ambiguous JUnit result")
        if node.tag in ("testsuite", "testsuites"):
            for key, tag in _COUNTS.items():
                if key in node.attrib and node.get(key) != str(sum(1 for _ in node.iter(tag))):
                    raise ValueError("inconsistent JUnit counts")
    return root


def _verify(result):
    from programbench.eval.eval import count_worker_crashes, parse_test_results

    replayed = []
    for branch, (xml, code) in _reports(result).items():
        root = _junit(xml)
        # Decode XML entities before the pinned detector's literal prefilter.
        if count_worker_crashes(ET.tostring(root, encoding="unicode")):
            raise ValueError("worker crashed during evaluation")
        rows = parse_test_results(xml, branch=branch).test_results
        if not rows or len(rows) != sum(1 for _ in root.iter("testcase")):
            raise ValueError("incomplete JUnit replay")
        if code == 1 and not any(row.status == "failure" for row in rows):
            raise ValueError("failed test invocation without a recorded failure")
        replayed.extend(rows)

    def signatures(rows):
        return sorted(json.dumps(row.model_dump(), sort_keys=True, allow_nan=False) for row in rows)

    if signatures(result.test_results) != signatures(replayed):
        raise ValueError("evaluation rows differ from JUnit evidence")


if __name__ == "__main__":
    root = Path(sys.argv[1])
    dependencies, instances = json.load(sys.stdin)
    archive = root / "source.zip"
    sys.path.insert(0, str(archive / "src"))
    sys.path.extend(dependencies)
    from programbench import submission
    from programbench.eval.eval import EvaluationResult

    if Path(submission.__file__) != archive / "src/programbench/submission.py":
        raise RuntimeError("unexpected scorer origin")
    for iid in instances:
        _verify(EvaluationResult.model_validate_json((root / f"{iid}.json").read_bytes()))
    scores = {}
    with zipfile.ZipFile(archive) as source:
        for iid in instances:
            metadata = json.loads(source.read(f"src/programbench/data/tasks/{iid}/tests.json"))
            metadata["instance_id"] = iid
            scores[iid] = submission.score_instance(root / f"{iid}.json", metadata)
    print(json.dumps(scores, allow_nan=False))
