#!/usr/bin/env python3
"""Genuine $0 offline paired compaction-vs-renewal workflow fixture ([D35]).

Exercises real git repositories, real git worktrees, real salvage refs, and
Epsilon's on-disk JSON/JSONL primitives (`roster.json`, `board.jsonl`, and
append-only `SessionTree` JSONL) in isolated temporary directories without
daemons, network calls, credentials, or destructive teardown.

Scenarios follow docs/research/2026-12-25-agensh-evaluation.md:
- Compare ordinary lossless compaction (ADR 0004, `replaces_through_id`) with
  fresh worker renewal after verified completion or an acknowledged Handoff.
- Preserve the prior Session tree and old worktree unconditionally ([D35]).
- Exercise untracked edits, fake/stale salvage refs, real salvage refs,
  unaccounted commits, self-acknowledged/interrupted handoffs, outstanding work
  without a successor, and duplicate claims.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

from policy import (  # noqa: E402
    RenewalDecision,
    RenewalPolicy,
    _compute_worktree_snapshot_tree,
    _has_unmerged_commits,
    _inspect_real_git_status,
    _is_safe_git_ref,
    _resolve_worktree_path,
    _run_git,
    evaluate_renewal,
)

GIT_ENV_IDENTITY: dict[str, str] = {
    "GIT_AUTHOR_NAME": "epsilon-eval",
    "GIT_AUTHOR_EMAIL": "eval@epsilon.local",
    "GIT_COMMITTER_NAME": "epsilon-eval",
    "GIT_COMMITTER_EMAIL": "eval@epsilon.local",
}

ALL_SCENARIOS: tuple[str, ...] = (
    "verified_completion_clean",
    "acknowledged_handoff_clean",
    "untracked_edit_blocked",
    "fake_salvage_ref_blocked",
    "real_salvage_ref_allowed",
    "stale_salvage_ref_blocked",
    "unmerged_commit_unaccounted_blocked",
    "unmerged_commit_with_clean_proof_allowed",
    "self_acknowledged_handoff_blocked",
    "duplicate_claim_blocked",
)


def _git(repo_path: Path, args: list[str]) -> str:
    return _run_git(str(repo_path), args, extra_env=GIT_ENV_IDENTITY).decode().strip()


def init_seed_repo(root: Path) -> tuple[Path, Path, str]:
    """Create a real git repo and an isolated worker worktree under root."""
    origin_repo = root / "repo"
    origin_repo.mkdir(parents=True, exist_ok=True)
    _git(origin_repo, ["init", "-b", "main"])
    (origin_repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(origin_repo, ["add", "app.py"])
    _git(origin_repo, ["commit", "-m", "seed commit"])
    base_sha = _git(origin_repo, ["rev-parse", "HEAD"])

    worker_worktree = root / "worktree-maker-1"
    _git(
        origin_repo,
        ["worktree", "add", "--quiet", "-b", "worker/maker-1", str(worker_worktree), "main"],
    )
    return origin_repo, worker_worktree, base_sha


def inspect_git_workspace(
    repo_path: Path,
    *,
    base_ref: str,
    mode: str = "worktree",
    preservation_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a normalized epsilon workspace snapshot from a real git checkout."""
    if not _is_safe_git_ref(base_ref):
        raise ValueError("expected a Git base ref")
    repo_path = _resolve_worktree_path(repo_path)
    inventory = _inspect_real_git_status(str(repo_path))
    base = _git(repo_path, ["rev-parse", "--verify", "--end-of-options", f"{base_ref}^{{commit}}"])
    return {
        "mode": mode,
        "repo_path": str(repo_path),
        "base_commit": base,
        "uncommitted_changes": inventory.uncommitted,
        "untracked_files": inventory.untracked,
        "is_dirty": inventory.uncommitted or inventory.untracked,
        "unmerged_commits": _has_unmerged_commits(str(repo_path), base, inventory.head),
        "preservation_proof": preservation_proof,
    }


def create_real_salvage_ref(repo_path: Path, ref_name: str) -> dict[str, Any]:
    """Capture the exact worktree (tracked + untracked) into a real git salvage ref.

    Uses a temporary GIT_INDEX_FILE so the worker's real index and files are
    never mutated.
    """
    inventory = _inspect_real_git_status(str(repo_path))
    tree_sha = _compute_worktree_snapshot_tree(str(repo_path), inventory)
    commit_sha = _git(
        repo_path,
        ["commit-tree", tree_sha, "-p", inventory.head, "-m", f"salvage snapshot {ref_name}"],
    )
    # Create a new ref without following or overwriting an existing worker ref.
    _git(repo_path, ["update-ref", "--no-deref", "--", ref_name, commit_sha, ""])
    return {
        "kind": "salvage_ref",
        "ref": ref_name,
        "verified": True,
    }


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    lines = [json.dumps(record, sort_keys=True) for record in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _active_branch(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Replay the fixture's abbreviated records with SessionTree append semantics."""
    by_id: dict[str, dict[str, Any]] = {}
    head = None

    def ancestors(cursor: str | None) -> Iterator[str]:
        # Parents must already exist at append time, so cycles are impossible.
        while cursor is not None:
            yield cursor
            cursor = by_id[cursor].get("parent_id")

    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("expected a Session tree record")
        if entry.get("type") == "branch_head":
            head = entry.get("head_id")
            if entry.keys() != {"type", "head_id"} or not isinstance(head, str) or head not in by_id:
                raise ValueError("invalid branch head")
            continue

        entry_id = entry.get("id")
        # Rust str::trim uses Unicode White_Space. Python also strips four C0 separators.
        if (
            not isinstance(entry_id, str)
            or all(ch.isspace() and ch not in "\x1c\x1d\x1e\x1f" for ch in entry_id)
            or entry_id in by_id
        ):
            raise ValueError("invalid or duplicate entry id")
        parent = entry.get("parent_id")
        if parent is None:
            if by_id:
                raise ValueError("non-root entry missing parent_id")
        elif not isinstance(parent, str) or parent not in by_id:
            raise ValueError("unknown parent_id")

        # Validate even records that a later append or branch switch will hide.
        kind = entry.get("kind")
        if kind == "compaction":
            if entry.get("replaces_through_id") not in ancestors(parent):
                raise ValueError("replaces_through_id must identify an ancestor")
        elif kind == "branch_summary":
            abandoned = entry.get("abandoned_head_id")
            if not isinstance(abandoned, str) or abandoned not in by_id:
                raise ValueError("unknown abandoned_head_id")
        elif kind not in ("session_meta", "turn"):
            raise ValueError("unsupported fixture entry kind")
        by_id[entry_id] = entry
        head = entry_id

    branch = [by_id[key] for key in ancestors(head)]
    branch.reverse()
    return branch


def project_compacted_context(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Match SessionTree::project_context on the active branch (ADR 0004)."""
    branch = _active_branch(entries)
    for compaction in reversed(branch):
        if compaction["kind"] == "compaction":
            cut = compaction["replaces_through_id"]
            boundary = next(i for i, entry in enumerate(branch) if entry["id"] == cut)
            return [compaction] + [e for e in branch[boundary + 1:] if e is not compaction]
    return branch


@dataclass(frozen=True)
class PairedTrialResult:
    """Measured outcome comparing compaction vs opt-in safe renewal on one scenario."""

    scenario: str
    compaction_session_lines: int
    compaction_prefix_preserved: bool
    compaction_projected_entries: int
    renewal_decision: RenewalDecision
    prior_session_preserved: bool
    prior_worktree_preserved: bool
    successor_spawned: bool
    successor_parent_session_id: str | None
    roster_and_board_recorded: bool


def run_paired_compaction_vs_renewal_trial(
    scenario: str,
    policy: RenewalPolicy,
    *,
    elapsed_secs: int,
    remaining_budget: int,
    total_budget: int,
) -> PairedTrialResult:
    """Execute one $0 offline paired compaction-vs-renewal trial on a real git repo."""
    with tempfile.TemporaryDirectory(prefix=f"epsilon-trial-{scenario}-") as tmpdir:
        root = Path(tmpdir)
        origin_repo, worker_wt, base_sha = init_seed_repo(root)

        prior_session_path = root / "session-maker-1.jsonl"
        seed_events: list[dict[str, Any]] = [
            {"id": "ev-0", "parent_id": None, "kind": "session_meta", "agent": "maker-1"},
            {"id": "ev-1", "parent_id": "ev-0", "kind": "turn", "summary": f"work for {scenario}"},
            {"id": "ev-2", "parent_id": "ev-1", "kind": "turn", "summary": "verification output"},
        ]
        write_jsonl(prior_session_path, seed_events)
        prior_sha_before = hashlib.sha256(prior_session_path.read_bytes()).hexdigest()

        # Arm A (ordinary lossless compaction baseline, ADR 0004): append a compaction
        # node with replaces_through_id onto a copy of the JSONL tree and verify prefix
        # immutability without replacing the worker or worktree.
        compaction_session_path = root / "session-compaction.jsonl"
        write_jsonl(compaction_session_path, seed_events)
        comp_bytes_before = compaction_session_path.read_bytes()
        append_jsonl(
            compaction_session_path,
            {
                "id": "ev-3",
                "parent_id": "ev-2",
                "kind": "compaction",
                "replaces_through_id": "ev-1",
                "summary": "lossless compaction summary",
            },
        )
        comp_bytes_after = compaction_session_path.read_bytes()
        compaction_prefix_preserved = comp_bytes_after.startswith(comp_bytes_before)
        compaction_entries = read_jsonl(compaction_session_path)
        compaction_lines = len(compaction_entries)
        compaction_projected_entries = len(project_compacted_context(compaction_entries))

        # Prepare scenario-specific real git + on-disk roster.json + board.jsonl state.
        worker_state = "waiting"
        verified_completion = False
        handoff: dict[str, Any] | None = None
        outstanding_work = False
        duplicate_claim = False
        preservation_proof: dict[str, Any] | None = None
        sentinel_file: Path | None = None
        sentinel_bytes: bytes | None = None

        if scenario == "verified_completion_clean":
            verified_completion = True
        elif scenario == "acknowledged_handoff_clean":
            outstanding_work = True
            handoff = {
                "card_kind": "Handoff",
                "artifact_id": "board-handoff-101",
                "acknowledged": True,
                "acknowledged_by": "coordinator",
            }
        elif scenario == "untracked_edit_blocked":
            verified_completion = True
            sentinel_file = worker_wt / "untracked_notes.txt"
            sentinel_bytes = b"must never be deleted on failed renewal\n"
            sentinel_file.write_bytes(sentinel_bytes)
        elif scenario == "fake_salvage_ref_blocked":
            verified_completion = True
            sentinel_file = worker_wt / "draft.py"
            sentinel_bytes = b"UNSAVED = True\n"
            sentinel_file.write_bytes(sentinel_bytes)
            preservation_proof = {
                "kind": "salvage_ref",
                "ref": "missing-ref",
                "verified": True,
            }
        elif scenario == "real_salvage_ref_allowed":
            verified_completion = True
            sentinel_file = worker_wt / "draft.py"
            sentinel_bytes = b"SALVAGED = True\n"
            sentinel_file.write_bytes(sentinel_bytes)
            preservation_proof = create_real_salvage_ref(worker_wt, "refs/salvage/maker-1-trial")
        elif scenario == "stale_salvage_ref_blocked":
            verified_completion = True
            sentinel_file = worker_wt / "draft.py"
            sentinel_file.write_bytes(b"v1\n")
            preservation_proof = create_real_salvage_ref(worker_wt, "refs/salvage/maker-1-stale")
            sentinel_bytes = b"v2-after-salvage\n"
            sentinel_file.write_bytes(sentinel_bytes)
        elif scenario == "unmerged_commit_unaccounted_blocked":
            verified_completion = True
            (worker_wt / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _git(worker_wt, ["add", "app.py"])
            _git(worker_wt, ["commit", "-m", "unmerged worker commit"])
        elif scenario == "unmerged_commit_with_clean_proof_allowed":
            verified_completion = True
            (worker_wt / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            _git(worker_wt, ["add", "app.py"])
            _git(worker_wt, ["commit", "-m", "worker commit with proof"])
            commit_sha = _git(worker_wt, ["rev-parse", "HEAD"])
            preservation_proof = {
                "kind": "clean_commit",
                "ref": commit_sha,
                "verified": True,
            }
        elif scenario == "self_acknowledged_handoff_blocked":
            outstanding_work = True
            handoff = {
                "card_kind": "Handoff",
                "artifact_id": "board-handoff-self",
                "acknowledged": True,
                "acknowledged_by": "maker-1",
            }
        elif scenario == "duplicate_claim_blocked":
            verified_completion = True
            duplicate_claim = True
        else:
            raise ValueError(f"unknown scenario: {scenario}")

        # Persist Epsilon-shaped roster.json and board.jsonl artifacts inside the trial dir.
        roster_path = root / "roster.json"
        roster_path.write_text(
            json.dumps(
                {
                    "members": {
                        "maker-1": {
                            "state": worker_state,
                            "workspace_path": str(worker_wt),
                            "session_id": "session-maker-1",
                        }
                    }
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        board_path = root / "board.jsonl"
        board_records: list[dict[str, Any]] = []
        if handoff is not None:
            board_records.append(
                {
                    "seq": 1,
                    "op_id": handoff["artifact_id"],
                    "from": "maker-1",
                    "kind": "handoff",
                }
            )
            if handoff["acknowledged"] and handoff["acknowledged_by"] is not None:
                board_records.append(
                    {
                        "seq": 2,
                        "op_id": f"{handoff['artifact_id']}-ack",
                        "reply_to": handoff["artifact_id"],
                        "from": handoff["acknowledged_by"],
                        "kind": "message",
                    }
                )
        write_jsonl(board_path, board_records)

        workspace_snapshot = inspect_git_workspace(
            worker_wt,
            base_ref=base_sha,
            mode="worktree",
            preservation_proof=preservation_proof,
        )
        state: dict[str, Any] = {
            "worker": {"name": "maker-1", "state": worker_state},
            "workspace": workspace_snapshot,
            "verified_completion": verified_completion,
            "handoff": handoff,
            "outstanding_work": outstanding_work,
            "duplicate_claim": duplicate_claim,
            "cooldown": {"seconds_since_last_renewal": elapsed_secs},
            "budget": {"remaining": remaining_budget, "total": total_budget},
        }

        # Arm B (opt-in safe renewal): evaluate fail-closed policy before spawning successor.
        decision = evaluate_renewal(state, policy)

        successor_spawned = False
        successor_parent_session_id: str | None = None
        if decision.allow:
            successor_session_path = root / "session-maker-2.jsonl"
            write_jsonl(
                successor_session_path,
                [
                    {
                        "id": "ev-succ-1",
                        "parent_session_id": "session-maker-1",
                        "kind": "renewal_spawn",
                        "agent": "maker-2",
                        "trigger": decision.trigger,
                    }
                ],
            )
            successor_wt = root / "worktree-maker-2"
            _git(
                origin_repo,
                ["worktree", "add", "--quiet", "-b", "worker/maker-2", str(successor_wt), "main"],
            )
            successor_records = read_jsonl(successor_session_path)
            successor_spawned = successor_wt.is_dir() and len(successor_records) == 1
            successor_parent_session_id = successor_records[0]["parent_session_id"]

        prior_session_preserved = (
            prior_session_path.is_file()
            and hashlib.sha256(prior_session_path.read_bytes()).hexdigest() == prior_sha_before
        )
        prior_worktree_preserved = worker_wt.is_dir() and (
            sentinel_file is None
            or (sentinel_file.is_file() and sentinel_file.read_bytes() == sentinel_bytes)
        )
        roster_and_board_recorded = roster_path.is_file() and board_path.is_file()

        return PairedTrialResult(
            scenario=scenario,
            compaction_session_lines=compaction_lines,
            compaction_prefix_preserved=compaction_prefix_preserved,
            compaction_projected_entries=compaction_projected_entries,
            renewal_decision=decision,
            prior_session_preserved=prior_session_preserved,
            prior_worktree_preserved=prior_worktree_preserved,
            successor_spawned=successor_spawned,
            successor_parent_session_id=successor_parent_session_id,
            roster_and_board_recorded=roster_and_board_recorded,
        )


def run_all_paired_trials(
    *,
    cooldown_secs: int,
    final_budget_ratio: Fraction,
) -> list[PairedTrialResult]:
    """Run the full offline paired matrix with explicit caller-supplied thresholds."""
    policy = RenewalPolicy(
        opt_in=True,
        cooldown_secs=cooldown_secs,
        final_budget_ratio=final_budget_ratio,
    )
    return [
        run_paired_compaction_vs_renewal_trial(
            scenario,
            policy,
            elapsed_secs=cooldown_secs,
            remaining_budget=50,
            total_budget=100,
        )
        for scenario in ALL_SCENARIOS
    ]


def main() -> int:
    # Explicit CLI harness inputs (caller-supplied; not library defaults).
    results = run_all_paired_trials(cooldown_secs=60, final_budget_ratio=Fraction(1, 5))
    summary = [
        {
            "scenario": r.scenario,
            "allow": r.renewal_decision.allow,
            "reasons": [c.value for c in r.renewal_decision.reasons],
            "compaction_prefix_preserved": r.compaction_prefix_preserved,
            "prior_session_preserved": r.prior_session_preserved,
            "prior_worktree_preserved": r.prior_worktree_preserved,
            "successor_spawned": r.successor_spawned,
        }
        for r in results
    ]
    print(json.dumps({"cost_usd": "0.00", "trials": summary}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
