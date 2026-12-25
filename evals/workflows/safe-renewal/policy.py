"""Strictly opt-in, evaluation-only safe worker renewal policy ([D35]).

Pure deterministic evaluator over existing epsilon swarm, workspace, and
Handoff Board state snapshots, with mechanical git verification whenever a
repository path or preservation proof is supplied. No daemon calls, no
wall-clock reads, no network calls, and no destructive workspace operations:
renewal evaluations always preserve the prior Session tree and worktree.

Renewal remains strictly opt-in disabled by default (DEFAULT_OPT_IN = False,
proposed). Numeric thresholds (cooldown_secs and final_budget_ratio) are
explicit caller-supplied inputs ("TBD, measure first"); no numeric defaults
are invented in this module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from enum import Enum
from fractions import Fraction
import math
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

# (proposed) Strictly opt-in by default; numeric thresholds remain "TBD, measure first".
DEFAULT_OPT_IN: bool = False  # (proposed)

# Aligned strictly with crates/epsilon-proto/src/swarm.rs::MemberState.
LIVE_WORKER_STATES: frozenset[str] = frozenset({"working"})
NON_LIVE_WORKER_STATES: frozenset[str] = frozenset({"waiting", "stopped", "killed"})
VALID_WORKSPACE_MODES: frozenset[str] = frozenset({"inherit", "worktree", "fork"})
DIRTY_PRESERVATION_KINDS: frozenset[str] = frozenset({"salvage_ref", "worktree_snapshot"})
CLEAN_PRESERVATION_KINDS: frozenset[str] = frozenset({"clean_commit"}) | DIRTY_PRESERVATION_KINDS

MAX_DECIMAL_EXPONENT: int = 10_000
GIT_TIMEOUT_SECS: float = 10.0

REQUIRED_STATE_KEYS: tuple[str, ...] = (
    "worker",
    "workspace",
    "verified_completion",
    "handoff",
    "outstanding_work",
    "duplicate_claim",
    "cooldown",
    "budget",
)
REQUIRED_WORKER_KEYS: tuple[str, ...] = ("name", "state")
REQUIRED_WORKSPACE_KEYS: tuple[str, ...] = (
    "mode",
    "repo_path",
    "uncommitted_changes",
    "untracked_files",
    "is_dirty",
    "unmerged_commits",
    "preservation_proof",
)
REQUIRED_PROOF_KEYS: tuple[str, ...] = ("kind", "ref", "verified")
REQUIRED_HANDOFF_KEYS: tuple[str, ...] = (
    "card_kind",
    "artifact_id",
    "acknowledged",
    "acknowledged_by",
)
REQUIRED_COOLDOWN_KEYS: tuple[str, ...] = ("seconds_since_last_renewal",)
REQUIRED_BUDGET_KEYS: tuple[str, ...] = ("remaining", "total")


class ReasonCode(str, Enum):
    """Machine-readable refusal reasons for safe worker renewal evaluation."""

    OPT_IN_DISABLED = "OPT_IN_DISABLED"
    MALFORMED_POLICY = "MALFORMED_POLICY"
    MALFORMED_STATE = "MALFORMED_STATE"
    INVALID_NUMERIC_TYPE = "INVALID_NUMERIC_TYPE"
    WORKER_LIVE = "WORKER_LIVE"
    WORKSPACE_DIRTY = "WORKSPACE_DIRTY"
    WORKSPACE_UNCOMMITTED_CHANGES = "WORKSPACE_UNCOMMITTED_CHANGES"
    WORKSPACE_UNTRACKED_FILES = "WORKSPACE_UNTRACKED_FILES"
    WORKSPACE_UNMERGED_COMMITS = "WORKSPACE_UNMERGED_COMMITS"
    PRESERVATION_PROOF_UNVERIFIED = "PRESERVATION_PROOF_UNVERIFIED"
    HANDOFF_UNACKNOWLEDGED = "HANDOFF_UNACKNOWLEDGED"
    HANDOFF_SELF_ACKNOWLEDGED = "HANDOFF_SELF_ACKNOWLEDGED"
    MISSING_COMPLETION_OR_HANDOFF = "MISSING_COMPLETION_OR_HANDOFF"
    OUTSTANDING_WORK_WITHOUT_SUCCESSOR = "OUTSTANDING_WORK_WITHOUT_SUCCESSOR"
    DUPLICATE_CLAIM = "DUPLICATE_CLAIM"
    COOLDOWN_ACTIVE = "COOLDOWN_ACTIVE"
    FINAL_BUDGET_CUTOFF_REACHED = "FINAL_BUDGET_CUTOFF_REACHED"


@dataclass(frozen=True)
class RenewalPolicy:
    """Configuration for opt-in evaluation-only safe worker renewal (proposed).

    When opt_in is True, both cooldown_secs and final_budget_ratio must be
    explicitly supplied by the caller ("TBD, measure first").
    """

    opt_in: bool = DEFAULT_OPT_IN
    cooldown_secs: int | float | Decimal | Fraction | None = None
    final_budget_ratio: int | float | Decimal | Fraction | None = None


@dataclass(frozen=True)
class RenewalDecision:
    """Deterministic fail-closed verdict for a worker renewal candidate."""

    allow: bool
    reasons: tuple[ReasonCode, ...]
    trigger: str | None = None
    preserve_session_tree: bool = True
    preserve_worktree: bool = True


def _add_reason(reasons: list[ReasonCode], code: ReasonCode) -> None:
    if code not in reasons:
        reasons.append(code)


def _is_strict_bool(value: Any) -> bool:
    return type(value) is bool


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _has_required_keys(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> bool:
    return all(key in mapping for key in keys)


def _parse_exact_number(value: Any) -> tuple[Fraction | None, ReasonCode | None]:
    """Convert finite numeric values to exact Fraction without float casts.

    Rejects bool (Python's int subclass), non-numeric types, NaN/Inf, and
    extreme Decimal exponents without raising OverflowError or losing IEEE-754
    precision on large integers (such as 2**55 +/- 1 or 10**400).
    """
    if isinstance(value, bool):
        return None, ReasonCode.INVALID_NUMERIC_TYPE
    if isinstance(value, int):
        return Fraction(value), None
    if isinstance(value, Fraction):
        return value, None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return None, ReasonCode.INVALID_NUMERIC_TYPE
        if abs(value.adjusted()) > MAX_DECIMAL_EXPONENT:
            return None, ReasonCode.INVALID_NUMERIC_TYPE
        return Fraction(value), None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None, ReasonCode.INVALID_NUMERIC_TYPE
        return Fraction(str(value)), None
    return None, ReasonCode.INVALID_NUMERIC_TYPE


def _is_safe_git_ref(ref: str) -> bool:
    if not _is_non_empty_str(ref):
        return False
    if ref.startswith("-"):
        return False
    return not any(ch.isspace() or ord(ch) < 32 for ch in ref)


def _run_git(
    repo_path: str,
    args: list[str],
    *,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[str] | None:
    if not os.path.isdir(repo_path):
        return None
    try:
        return subprocess.run(
            ["git", "-C", repo_path, *args],
            capture_output=True,
            text=True,
            check=False,
            env=dict(env) if env is not None else None,
            timeout=GIT_TIMEOUT_SECS,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _inspect_real_git_status(repo_path: str) -> tuple[bool, bool, bool]:
    """Return (repo_ok, has_uncommitted_changes, has_untracked_files)."""
    inside = _run_git(repo_path, ["rev-parse", "--is-inside-work-tree"])
    if inside is None or inside.returncode != 0 or inside.stdout.strip() != "true":
        return False, False, False

    status = _run_git(repo_path, ["status", "--porcelain", "--untracked-files=all"])
    if status is None or status.returncode != 0:
        return False, False, False

    has_uncommitted = False
    has_untracked = False
    for line in status.stdout.splitlines():
        if not line:
            continue
        if line.startswith("?? "):
            has_untracked = True
        else:
            has_uncommitted = True
    return True, has_uncommitted, has_untracked


def _compute_worktree_snapshot_tree(repo_path: str) -> str | None:
    """Compute the exact git tree hash of repo_path using a temporary index."""
    try:
        with tempfile.TemporaryDirectory(prefix="epsilon-safe-renewal-idx-") as tmpdir:
            tmp_index = str(Path(tmpdir) / "index")
            env = {**os.environ, "GIT_INDEX_FILE": tmp_index}
            add_proc = _run_git(repo_path, ["add", "-A"], env=env)
            if add_proc is None or add_proc.returncode != 0:
                return None
            tree_proc = _run_git(repo_path, ["write-tree"], env=env)
            if tree_proc is None or tree_proc.returncode != 0:
                return None
            tree_sha = tree_proc.stdout.strip()
            return tree_sha if tree_sha else None
    except OSError:
        return None


def _verify_git_preservation_proof(
    *,
    repo_path: str | None,
    proof: Mapping[str, Any],
    dirty_files_present: bool,
    unmerged_commits: bool,
) -> bool:
    """Mechanically verify a preservation proof against real git repo state.

    Never trusts a self-declared dict or missing ref string.
    """
    kind = proof["kind"]
    ref = proof["ref"]
    verified = proof["verified"]

    if not verified or repo_path is None or not _is_safe_git_ref(ref):
        return False

    if dirty_files_present and kind not in DIRTY_PRESERVATION_KINDS:
        return False

    commit_proc = _run_git(repo_path, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    if commit_proc is None or commit_proc.returncode != 0 or not commit_proc.stdout.strip():
        return False

    if dirty_files_present:
        ref_tree_proc = _run_git(repo_path, ["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"])
        if ref_tree_proc is None or ref_tree_proc.returncode != 0:
            return False
        ref_tree_sha = ref_tree_proc.stdout.strip()
        live_tree_sha = _compute_worktree_snapshot_tree(repo_path)
        if not ref_tree_sha or live_tree_sha is None or live_tree_sha != ref_tree_sha:
            return False

    if unmerged_commits:
        anc_proc = _run_git(repo_path, ["merge-base", "--is-ancestor", "HEAD", ref])
        if anc_proc is None or anc_proc.returncode != 0:
            return False

    return True


def _validate_policy(
    policy: Any,
) -> tuple[list[ReasonCode], Fraction | None, Fraction | None]:
    reasons: list[ReasonCode] = []
    if not isinstance(policy, RenewalPolicy):
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
        return reasons, None, None

    opt_in_valid = _is_strict_bool(policy.opt_in)
    if not opt_in_valid:
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)

    valid_cooldown: Fraction | None = None
    if policy.cooldown_secs is None:
        if opt_in_valid and policy.opt_in is True:
            _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
    else:
        cooldown, cooldown_err = _parse_exact_number(policy.cooldown_secs)
        if cooldown_err is not None:
            _add_reason(reasons, cooldown_err)
        elif cooldown is None or cooldown < 0:
            _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
        else:
            valid_cooldown = cooldown

    valid_cutoff: Fraction | None = None
    if policy.final_budget_ratio is None:
        if opt_in_valid and policy.opt_in is True:
            _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
    else:
        cutoff, cutoff_err = _parse_exact_number(policy.final_budget_ratio)
        if cutoff_err is not None:
            _add_reason(reasons, cutoff_err)
        elif cutoff is None or cutoff < 0 or cutoff >= 1:
            _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
        else:
            valid_cutoff = cutoff

    return reasons, valid_cooldown, valid_cutoff


def _validate_preservation_proof_shape(proof: Any) -> tuple[Mapping[str, Any] | None, ReasonCode | None]:
    if proof is None:
        return None, None
    if not isinstance(proof, Mapping) or not _has_required_keys(proof, REQUIRED_PROOF_KEYS):
        return None, ReasonCode.MALFORMED_STATE

    kind = proof["kind"]
    ref = proof["ref"]
    verified = proof["verified"]
    if (
        not isinstance(kind, str)
        or kind not in CLEAN_PRESERVATION_KINDS
        or not _is_non_empty_str(ref)
        or not _is_strict_bool(verified)
    ):
        return None, ReasonCode.MALFORMED_STATE

    return proof, None


def _check_worker(worker: Any, reasons: list[ReasonCode]) -> str | None:
    if not isinstance(worker, Mapping) or not _has_required_keys(worker, REQUIRED_WORKER_KEYS):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return None

    worker_name = worker["name"]
    if not _is_non_empty_str(worker_name):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        worker_name_clean: str | None = None
    else:
        worker_name_clean = worker_name.strip()

    worker_state = worker["state"]
    if not isinstance(worker_state, str):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return worker_name_clean

    if worker_state in LIVE_WORKER_STATES:
        _add_reason(reasons, ReasonCode.WORKER_LIVE)
    elif worker_state not in NON_LIVE_WORKER_STATES:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)

    return worker_name_clean


def _check_workspace(workspace: Any, reasons: list[ReasonCode]) -> None:
    if not isinstance(workspace, Mapping) or not _has_required_keys(
        workspace, REQUIRED_WORKSPACE_KEYS
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    mode = workspace["mode"]
    if not isinstance(mode, str) or mode not in VALID_WORKSPACE_MODES:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)

    repo_path = workspace["repo_path"]
    if repo_path is not None and not _is_non_empty_str(repo_path):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    uncommitted = workspace["uncommitted_changes"]
    untracked = workspace["untracked_files"]
    is_dirty = workspace["is_dirty"]
    unmerged_commits = workspace["unmerged_commits"]
    if (
        not _is_strict_bool(uncommitted)
        or not _is_strict_bool(untracked)
        or not _is_strict_bool(is_dirty)
        or not _is_strict_bool(unmerged_commits)
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    proof, proof_shape_err = _validate_preservation_proof_shape(workspace["preservation_proof"])
    if proof_shape_err is not None:
        _add_reason(reasons, proof_shape_err)
        return

    effective_uncommitted = uncommitted
    effective_untracked = untracked
    if repo_path is not None:
        repo_ok, real_uncommitted, real_untracked = _inspect_real_git_status(repo_path)
        if not repo_ok:
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return
        effective_uncommitted = effective_uncommitted or real_uncommitted
        effective_untracked = effective_untracked or real_untracked

    dirty_files_present = effective_uncommitted or effective_untracked or is_dirty

    if proof is not None:
        proof_ok = _verify_git_preservation_proof(
            repo_path=repo_path,
            proof=proof,
            dirty_files_present=dirty_files_present,
            unmerged_commits=unmerged_commits,
        )
        if proof_ok:
            return
        _add_reason(reasons, ReasonCode.PRESERVATION_PROOF_UNVERIFIED)

    if effective_uncommitted:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNCOMMITTED_CHANGES)
    if effective_untracked:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNTRACKED_FILES)
    if is_dirty and not effective_uncommitted and not effective_untracked:
        _add_reason(reasons, ReasonCode.WORKSPACE_DIRTY)
    if unmerged_commits:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNMERGED_COMMITS)


def _check_completion_handoff_and_claims(
    state: Mapping[str, Any],
    worker_name: str | None,
    reasons: list[ReasonCode],
) -> str | None:
    if (
        "verified_completion" not in state
        or "handoff" not in state
        or "outstanding_work" not in state
        or "duplicate_claim" not in state
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return None

    verified_completion = state["verified_completion"]
    outstanding_work = state["outstanding_work"]
    duplicate_claim = state["duplicate_claim"]
    if (
        not _is_strict_bool(verified_completion)
        or not _is_strict_bool(outstanding_work)
        or not _is_strict_bool(duplicate_claim)
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return None

    if duplicate_claim:
        _add_reason(reasons, ReasonCode.DUPLICATE_CLAIM)

    handoff = state["handoff"]
    handoff_present = handoff is not None
    handoff_acknowledged = False
    handoff_self_acknowledged = False

    if handoff_present:
        if not isinstance(handoff, Mapping) or not _has_required_keys(
            handoff, REQUIRED_HANDOFF_KEYS
        ):
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return None

        card_kind = handoff["card_kind"]
        artifact_id = handoff["artifact_id"]
        acknowledged = handoff["acknowledged"]
        acknowledged_by = handoff["acknowledged_by"]
        if (
            card_kind != "Handoff"
            or not _is_non_empty_str(artifact_id)
            or not _is_strict_bool(acknowledged)
        ):
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return None

        if acknowledged:
            if not _is_non_empty_str(acknowledged_by):
                _add_reason(reasons, ReasonCode.MALFORMED_STATE)
                return None
            if worker_name is not None and acknowledged_by.strip() == worker_name:
                handoff_self_acknowledged = True
            else:
                handoff_acknowledged = True
        elif acknowledged_by is not None:
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return None

    if outstanding_work and not handoff_acknowledged:
        if handoff_self_acknowledged:
            _add_reason(reasons, ReasonCode.HANDOFF_SELF_ACKNOWLEDGED)
        _add_reason(reasons, ReasonCode.OUTSTANDING_WORK_WITHOUT_SUCCESSOR)
        return None

    if verified_completion and handoff_acknowledged:
        return "verified_completion_and_handoff"
    if verified_completion:
        return "verified_completion"
    if handoff_acknowledged:
        return "acknowledged_handoff"

    if handoff_self_acknowledged:
        _add_reason(reasons, ReasonCode.HANDOFF_SELF_ACKNOWLEDGED)
    elif handoff_present:
        _add_reason(reasons, ReasonCode.HANDOFF_UNACKNOWLEDGED)
    else:
        _add_reason(reasons, ReasonCode.MISSING_COMPLETION_OR_HANDOFF)
    return None


def _check_cooldown(
    cooldown: Any, cooldown_secs: Fraction | None, reasons: list[ReasonCode]
) -> None:
    if not isinstance(cooldown, Mapping) or not _has_required_keys(
        cooldown, REQUIRED_COOLDOWN_KEYS
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    elapsed_raw = cooldown["seconds_since_last_renewal"]
    if elapsed_raw is None:
        return

    elapsed, err = _parse_exact_number(elapsed_raw)
    if err is not None:
        _add_reason(reasons, err)
        return
    if elapsed is None or elapsed < 0:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    if cooldown_secs is not None and elapsed < cooldown_secs:
        _add_reason(reasons, ReasonCode.COOLDOWN_ACTIVE)


def _check_budget(
    budget: Any, final_budget_ratio: Fraction | None, reasons: list[ReasonCode]
) -> None:
    if not isinstance(budget, Mapping) or not _has_required_keys(
        budget, REQUIRED_BUDGET_KEYS
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    remaining, rem_err = _parse_exact_number(budget["remaining"])
    total, tot_err = _parse_exact_number(budget["total"])
    if rem_err is not None:
        _add_reason(reasons, rem_err)
    if tot_err is not None:
        _add_reason(reasons, tot_err)
    if rem_err is not None or tot_err is not None:
        return

    if remaining is None or total is None or remaining < 0 or total <= 0 or remaining > total:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    if final_budget_ratio is not None and remaining <= final_budget_ratio * total:
        _add_reason(reasons, ReasonCode.FINAL_BUDGET_CUTOFF_REACHED)


def evaluate_renewal(
    state: Mapping[str, Any],
    policy: RenewalPolicy | None = None,
) -> RenewalDecision:
    """Evaluate whether a worker may be safely renewed under [D35] fail-closed rules.

    Parameters
    ----------
    state:
        Snapshot mapping containing existing epsilon swarm, workspace, Handoff,
        claim, cooldown, and budget fields. Every supported field listed below
        must be explicitly present (omitting any field fails closed with
        MALFORMED_STATE):
          - worker: {"name": str, "state": "working"|"waiting"|"stopped"|"killed"}
          - workspace: {
                "mode": "inherit"|"worktree"|"fork",
                "repo_path": str | None,
                "uncommitted_changes": bool,
                "untracked_files": bool,
                "is_dirty": bool,
                "unmerged_commits": bool,
                "preservation_proof": {"kind": str, "ref": str, "verified": bool} | None,
            }
          - verified_completion: bool
          - handoff: None | {
                "card_kind": "Handoff",
                "artifact_id": str,
                "acknowledged": bool,
                "acknowledged_by": str | None,
            }
          - outstanding_work: bool
          - duplicate_claim: bool
          - cooldown: {"seconds_since_last_renewal": int | float | Decimal | Fraction | None}
          - budget: {
                "remaining": int | float | Decimal | Fraction,
                "total": int | float | Decimal | Fraction,
            }
    policy:
        Optional RenewalPolicy. Defaults to RenewalPolicy(opt_in=False), which
        cleanly declines renewal unless explicitly opted in with caller-supplied
        cooldown_secs and final_budget_ratio thresholds.
    """
    active_policy = RenewalPolicy() if policy is None else policy
    reasons: list[ReasonCode] = []

    policy_errors, valid_cooldown, valid_cutoff = _validate_policy(active_policy)
    for err in policy_errors:
        _add_reason(reasons, err)

    if isinstance(active_policy, RenewalPolicy) and active_policy.opt_in is False:
        _add_reason(reasons, ReasonCode.OPT_IN_DISABLED)

    if not isinstance(state, Mapping):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return RenewalDecision(
            allow=False,
            reasons=tuple(reasons),
            trigger=None,
            preserve_session_tree=True,
            preserve_worktree=True,
        )

    for key in REQUIRED_STATE_KEYS:
        if key not in state:
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)

    worker_name: str | None = None
    if "worker" in state:
        worker_name = _check_worker(state["worker"], reasons)
    if "workspace" in state:
        _check_workspace(state["workspace"], reasons)
    trigger = _check_completion_handoff_and_claims(state, worker_name, reasons)
    if "cooldown" in state:
        _check_cooldown(state["cooldown"], valid_cooldown, reasons)
    if "budget" in state:
        _check_budget(state["budget"], valid_cutoff, reasons)

    if reasons:
        return RenewalDecision(
            allow=False,
            reasons=tuple(reasons),
            trigger=None,
            preserve_session_tree=True,
            preserve_worktree=True,
        )

    return RenewalDecision(
        allow=True,
        reasons=(),
        trigger=trigger,
        preserve_session_tree=True,
        preserve_worktree=True,
    )
