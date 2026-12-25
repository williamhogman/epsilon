"""Strictly opt-in, evaluation-only safe worker renewal policy ([D35]).

Pure deterministic evaluator over existing epsilon swarm, workspace, and
Handoff Board state snapshots. No I/O, no wall-clock reads, no network calls,
and no destructive workspace operations: renewal evaluations always preserve
the prior Session tree and worktree.

All default thresholds in this module are (proposed) evaluation-only defaults,
never owner-approved production constants ("TBD, measure first").
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import math
from typing import Any

# (proposed) Evaluation-only defaults. Production defaults remain TBD, measure first.
DEFAULT_OPT_IN: bool = False  # (proposed) Strictly opt-in by default.
DEFAULT_COOLDOWN_SECS: float = 300.0  # (proposed) Minimum elapsed seconds between renewals.
DEFAULT_FINAL_BUDGET_RATIO: float = 0.15  # (proposed) Refuse renewal at or below 15% budget.

LIVE_WORKER_STATES: frozenset[str] = frozenset({"working"})
NON_LIVE_WORKER_STATES: frozenset[str] = frozenset({"idle", "waiting", "stopped"})
VALID_WORKSPACE_MODES: frozenset[str] = frozenset({"inherit", "worktree", "fork"})
DIRTY_PRESERVATION_KINDS: frozenset[str] = frozenset({"salvage_ref", "worktree_snapshot"})
CLEAN_PRESERVATION_KINDS: frozenset[str] = frozenset({"clean_commit"}) | DIRTY_PRESERVATION_KINDS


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
    HANDOFF_UNACKNOWLEDGED = "HANDOFF_UNACKNOWLEDGED"
    MISSING_COMPLETION_OR_HANDOFF = "MISSING_COMPLETION_OR_HANDOFF"
    COOLDOWN_ACTIVE = "COOLDOWN_ACTIVE"
    FINAL_BUDGET_CUTOFF_REACHED = "FINAL_BUDGET_CUTOFF_REACHED"


@dataclass(frozen=True)
class RenewalPolicy:
    """Configuration for opt-in evaluation-only safe worker renewal (proposed)."""

    opt_in: bool = DEFAULT_OPT_IN
    cooldown_secs: float = DEFAULT_COOLDOWN_SECS
    final_budget_ratio: float = DEFAULT_FINAL_BUDGET_RATIO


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


def _parse_strict_number(value: Any) -> tuple[float | None, ReasonCode | None]:
    """Accept finite int/float while explicitly rejecting bool and non-numbers."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None, ReasonCode.INVALID_NUMERIC_TYPE
    parsed = float(value)
    if not math.isfinite(parsed):
        return None, ReasonCode.INVALID_NUMERIC_TYPE
    return parsed, None


def _validate_policy(policy: RenewalPolicy) -> list[ReasonCode]:
    reasons: list[ReasonCode] = []
    if not isinstance(policy, RenewalPolicy):
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)
        return reasons

    if not _is_strict_bool(policy.opt_in):
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)

    cooldown, cooldown_err = _parse_strict_number(policy.cooldown_secs)
    if cooldown_err is not None:
        _add_reason(reasons, cooldown_err)
    elif cooldown is None or cooldown < 0.0:
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)

    cutoff, cutoff_err = _parse_strict_number(policy.final_budget_ratio)
    if cutoff_err is not None:
        _add_reason(reasons, cutoff_err)
    elif cutoff is None or cutoff < 0.0 or cutoff >= 1.0:
        _add_reason(reasons, ReasonCode.MALFORMED_POLICY)

    return reasons


def _validate_preservation_proof(
    proof: Any, *, dirty_files_present: bool
) -> tuple[bool, ReasonCode | None]:
    """Validate an explicit commit/salvage preservation proof.

    Returns (is_valid_proof, error_code). If proof is None, returns (False, None).
    A 'clean_commit' proof cannot excuse an actively dirty working tree; only
    explicit salvage/snapshot proofs ('salvage_ref', 'worktree_snapshot') can
    preserve uncommitted or untracked changes.
    """
    if proof is None:
        return False, None
    if not isinstance(proof, Mapping):
        return False, ReasonCode.MALFORMED_STATE

    kind = proof.get("kind")
    ref = proof.get("ref")
    verified = proof.get("verified")
    if (
        not isinstance(kind, str)
        or kind not in CLEAN_PRESERVATION_KINDS
        or not _is_non_empty_str(ref)
        or not _is_strict_bool(verified)
    ):
        return False, ReasonCode.MALFORMED_STATE

    if not verified:
        return False, None

    if dirty_files_present and kind not in DIRTY_PRESERVATION_KINDS:
        return False, None

    return True, None


def _check_worker(worker: Any, reasons: list[ReasonCode]) -> None:
    if not isinstance(worker, Mapping):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    if not _is_non_empty_str(worker.get("name")):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)

    worker_state = worker.get("state")
    if not isinstance(worker_state, str):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    if worker_state in LIVE_WORKER_STATES:
        _add_reason(reasons, ReasonCode.WORKER_LIVE)
    elif worker_state not in NON_LIVE_WORKER_STATES:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)


def _check_workspace(workspace: Any, reasons: list[ReasonCode]) -> None:
    if not isinstance(workspace, Mapping):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    mode = workspace.get("mode")
    if not isinstance(mode, str) or mode not in VALID_WORKSPACE_MODES:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)

    if "uncommitted_changes" not in workspace or "untracked_files" not in workspace:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    uncommitted = workspace["uncommitted_changes"]
    untracked = workspace["untracked_files"]
    if not _is_strict_bool(uncommitted) or not _is_strict_bool(untracked):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    is_dirty = workspace.get("is_dirty", False)
    if not _is_strict_bool(is_dirty):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    unmerged_commits = workspace.get("unmerged_commits", False)
    if not _is_strict_bool(unmerged_commits):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    dirty_files_present = uncommitted or untracked or is_dirty
    has_proof, proof_err = _validate_preservation_proof(
        workspace.get("preservation_proof"),
        dirty_files_present=dirty_files_present,
    )
    if proof_err is not None:
        _add_reason(reasons, proof_err)
        return

    if has_proof:
        return

    if uncommitted:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNCOMMITTED_CHANGES)
    if untracked:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNTRACKED_FILES)
    if is_dirty and not uncommitted and not untracked:
        _add_reason(reasons, ReasonCode.WORKSPACE_DIRTY)
    if unmerged_commits:
        _add_reason(reasons, ReasonCode.WORKSPACE_UNMERGED_COMMITS)


def _check_completion_and_handoff(
    state: Mapping[str, Any], reasons: list[ReasonCode]
) -> str | None:
    if "verified_completion" not in state or "handoff" not in state:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return None

    verified_completion = state["verified_completion"]
    if not _is_strict_bool(verified_completion):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return None

    handoff = state["handoff"]
    handoff_acknowledged = False
    handoff_present = handoff is not None

    if handoff_present:
        if not isinstance(handoff, Mapping):
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return None

        card_kind = handoff.get("card_kind")
        artifact_id = handoff.get("artifact_id")
        acknowledged = handoff.get("acknowledged")
        if (
            card_kind != "Handoff"
            or not _is_non_empty_str(artifact_id)
            or not _is_strict_bool(acknowledged)
        ):
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return None

        if acknowledged:
            if not _is_non_empty_str(handoff.get("acknowledged_by")):
                _add_reason(reasons, ReasonCode.MALFORMED_STATE)
                return None
            handoff_acknowledged = True

    if verified_completion and handoff_acknowledged:
        return "verified_completion_and_handoff"
    if verified_completion:
        return "verified_completion"
    if handoff_acknowledged:
        return "acknowledged_handoff"

    if handoff_present:
        _add_reason(reasons, ReasonCode.HANDOFF_UNACKNOWLEDGED)
    else:
        _add_reason(reasons, ReasonCode.MISSING_COMPLETION_OR_HANDOFF)
    return None


def _check_cooldown(
    cooldown: Any, cooldown_secs: float | None, reasons: list[ReasonCode]
) -> None:
    if not isinstance(cooldown, Mapping) or "seconds_since_last_renewal" not in cooldown:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    elapsed_raw = cooldown["seconds_since_last_renewal"]
    if elapsed_raw is None:
        return

    elapsed, err = _parse_strict_number(elapsed_raw)
    if err is not None:
        _add_reason(reasons, err)
        return
    if elapsed is None or elapsed < 0.0:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    if cooldown_secs is not None and elapsed < cooldown_secs:
        _add_reason(reasons, ReasonCode.COOLDOWN_ACTIVE)


def _check_budget(
    budget: Any, final_budget_ratio: float | None, reasons: list[ReasonCode]
) -> None:
    if (
        not isinstance(budget, Mapping)
        or "remaining" not in budget
        or "total" not in budget
    ):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    remaining, rem_err = _parse_strict_number(budget["remaining"])
    total, tot_err = _parse_strict_number(budget["total"])
    if rem_err is not None:
        _add_reason(reasons, rem_err)
    if tot_err is not None:
        _add_reason(reasons, tot_err)
    if rem_err is not None or tot_err is not None:
        return

    if remaining is None or total is None or remaining < 0.0 or total <= 0.0 or remaining > total:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return

    ratio = remaining / total
    if final_budget_ratio is not None and ratio <= final_budget_ratio:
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
        cooldown, and budget fields:
          - worker: {"name": str, "state": "working"|"idle"|"waiting"|"stopped"}
          - workspace: {
                "mode": "inherit"|"worktree"|"fork",
                "uncommitted_changes": bool,
                "untracked_files": bool,
                "is_dirty": bool (optional),
                "unmerged_commits": bool (optional),
                "preservation_proof": {"kind": str, "ref": str, "verified": bool} | None (optional),
            }
          - verified_completion: bool
          - handoff: None | {
                "card_kind": "Handoff",
                "artifact_id": str,
                "acknowledged": bool,
                "acknowledged_by": str (required when acknowledged is True),
            }
          - cooldown: {"seconds_since_last_renewal": int | float | None}
          - budget: {"remaining": int | float, "total": int | float}
    policy:
        Optional RenewalPolicy. Defaults to RenewalPolicy(opt_in=False), which
        cleanly declines renewal unless explicitly opted in.
    """
    active_policy = RenewalPolicy() if policy is None else policy
    reasons: list[ReasonCode] = []

    policy_errors = _validate_policy(active_policy)
    for err in policy_errors:
        _add_reason(reasons, err)

    if isinstance(active_policy, RenewalPolicy) and active_policy.opt_in is False:
        _add_reason(reasons, ReasonCode.OPT_IN_DISABLED)

    valid_cooldown = (
        float(active_policy.cooldown_secs)
        if not policy_errors
        else None
    )
    valid_cutoff = (
        float(active_policy.final_budget_ratio)
        if not policy_errors
        else None
    )

    if not isinstance(state, Mapping):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return RenewalDecision(
            allow=False,
            reasons=tuple(reasons),
            trigger=None,
            preserve_session_tree=True,
            preserve_worktree=True,
        )

    _check_worker(state.get("worker"), reasons)
    _check_workspace(state.get("workspace"), reasons)
    trigger = _check_completion_and_handoff(state, reasons)
    _check_cooldown(state.get("cooldown"), valid_cooldown, reasons)
    _check_budget(state.get("budget"), valid_cutoff, reasons)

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
