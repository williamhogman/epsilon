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
import re
import stat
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


def _is_swarm_member_name(value: Any) -> bool:
    """Check possible names only. A snapshot cannot prove roster membership."""
    # epsilon-core/src/swarm.rs reserves coordinator at spawn, but it is
    # already a member (ADR 0007). The grammar excludes cos/ and builtin:.
    return (
        isinstance(value, str)
        and re.fullmatch(r"[a-z0-9][a-z0-9_-]*", value) is not None
        and value not in ("all", "user", "system", "self-reflect", "chief-of-staff")
    )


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


def _resolve_worktree_path(repo_path: Path | str) -> Path:
    """Resolve the checkout once at capture and reject redirected paths at evaluation."""
    try:
        return Path(repo_path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:  # Older Python raises RuntimeError for symlink loops.
        raise ValueError("cannot resolve worker checkout") from exc


def _run_git(
    repo_path: str,
    args: list[str],
    *,
    extra_env: Mapping[str, str] | None = None,
    data: bytes | None = None,
) -> bytes:
    """Run Git only for this checkout, without inherited selectors or traces."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_ATTR_NOSYSTEM="1",
        GIT_OPTIONAL_LOCKS="0",  # status must not refresh the worker's index on disk
        GIT_NO_REPLACE_OBJECTS="1",
        GIT_GRAFT_FILE="",  # An empty path overrides the shared info/grafts file.
        GIT_NO_LAZY_FETCH="1",
        GIT_ALLOW_PROTOCOL="",
    )
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(
            [
                "git", "-C", repo_path,
                "-c", "core.commitGraph=false",  # Use actual commit parents for both history checks.
                "-c", "core.fsmonitor=false",
                "-c", "core.untrackedCache=false",
                "-c", "core.splitIndex=false",
                "-c", "core.autocrlf=false",
                "-c", "core.fileMode=true",
                "-c", "core.symlinks=true",
                "-c", "core.ignoreCase=false",
                "-c", "core.precomposeUnicode=false",
                "-c", f"core.attributesFile={os.devnull}",
                "-c", f"core.hooksPath={os.devnull}",
                "-c", f"core.excludesFile={os.devnull}",
                *args,
            ],
            input=data,
            capture_output=True,
            env=env,
            timeout=GIT_TIMEOUT_SECS,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"could not run git {args[0]}") from exc
    # Git can exit successfully with partial output, e.g. an unreadable directory.
    if proc.returncode or proc.stderr:
        raise ValueError(f"git {args[0]} failed or reported diagnostics")
    if "-z" in args and proc.stdout and not proc.stdout.endswith(b"\0"):
        raise ValueError(f"incomplete git {args[0]} output")
    return proc.stdout


# Raw Git path -> (mode, blob object ID).
_TreeEntries = dict[bytes, tuple[bytes, bytes]]


def _disk_entries(repo_path: str, paths: list[bytes]) -> _TreeEntries | None:
    """Read actual names, types and bytes independently of Git's cached stat data."""
    root = Path(repo_path)
    names: dict[Path, set[str]] = {}
    disk: _TreeEntries = {}
    for path in paths:
        relative = Path(os.fsdecode(path))
        parent = root
        for part in relative.parts:
            child = parent / part
            try:
                mode = child.lstat().st_mode
            except FileNotFoundError:
                break  # A genuinely deleted tracked path contributes no entry.
            if parent not in names:
                names[parent] = set(os.listdir(parent))
            if part not in names[parent]:
                # Lookup resolved an alias, e.g. a different spelling on a
                # case-insensitive volume. Do not certify that spelling.
                return None
            if stat.S_ISDIR(mode):
                parent = child
                continue
            if child != root / relative:
                break  # A file or link replaced a directory. Never follow it.
            if stat.S_ISLNK(mode):
                target = os.fsencode(os.readlink(child))
                oid = _run_git(repo_path, ["hash-object", "--no-filters", "--stdin"], data=target)
                git_mode = b"120000"
            elif stat.S_ISREG(mode):
                oid = _run_git(repo_path, ["hash-object", "--no-filters", "--", str(relative)])
                git_mode = b"100755" if mode & stat.S_IXUSR else b"100644"
            else:
                raise ValueError("unsupported worktree file type")
            disk[path] = (git_mode, oid.strip())
    return disk


@dataclass(frozen=True)
class _GitInventory:
    head: str
    index_info: bytes
    disk: _TreeEntries | None
    uncommitted: bool
    untracked: bool


def _inspect_real_git_status(repo_path: str) -> _GitInventory:
    """Inventory a worktree root with a real, fully visible index."""
    location = _run_git(
        repo_path, ["rev-parse", "--is-inside-work-tree", "--show-prefix", "--verify", "HEAD"]
    )
    inside, prefix, head = location.splitlines()
    if inside != b"true" or prefix or not head:
        raise ValueError("expected a Git worktree root")
    index_path = _run_git(repo_path, ["rev-parse", "--git-path", "index"]).removesuffix(b"\n")
    index = Path(repo_path) / os.fsdecode(index_path)
    if not index.is_file() or index.is_symlink() or index.with_name("index.lock").exists():
        raise ValueError("missing or unavailable worker index")

    # Lowercase and S tags can conceal edits (assume-unchanged or skip-worktree).
    # Unmerged entries and gitlinks cannot be preserved by a single file tree.
    entries = _run_git(
        repo_path, ["ls-files", "-v", "--stage", "--others", "--exclude-standard", "-z"]
    )
    index_info = bytearray()
    paths = []
    indexed: _TreeEntries = {}
    untracked = set()
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        if entry.startswith(b"? ") and not entry.endswith(b"/"):
            path = entry[2:]
            untracked.add(path)
        elif entry.startswith((b"H 100644 ", b"H 100755 ", b"H 120000 ")):
            metadata, path = entry.split(b"\t", 1)
            if not metadata.endswith(b" 0"):
                raise ValueError("unmerged worker index")
            _, mode, oid, _ = metadata.split()
            indexed[path] = (mode, oid)
            index_info.extend(entry[2:] + b"\0")
        else:
            raise ValueError("unsupported worker index or nested repository")
        paths.append(path)

    # A Git clean filter or text conversion can make different bytes produce
    # the same blob. This offline fixture supports byte-preserving paths only.
    attrs = _run_git(
        repo_path, ["check-attr", "--all", "--stdin", "-z"],
        data=b"".join(path + b"\0" for path in paths),
    )
    conversions = {b"filter", b"text", b"eol", b"crlf", b"ident", b"working-tree-encoding"}
    if conversions.intersection(attrs.split(b"\0")[1::3]):
        raise ValueError("cannot prove byte preservation with Git conversion attributes")

    status = _run_git(
        repo_path,
        [
            "status", "--porcelain=v1", "-z", "--no-renames",
            "--untracked-files=all", "--ignore-submodules=none",
        ],
    )
    records = status.split(b"\0")
    if untracked != {record[3:] for record in records if record.startswith(b"?? ")}:
        raise ValueError("inconsistent Git inventory")
    disk = _disk_entries(repo_path, paths)
    changed = disk is None or any(disk.get(path) != entry for path, entry in indexed.items())
    return _GitInventory(
        head=head.decode("ascii"),
        index_info=bytes(index_info),
        disk=disk,
        uncommitted=changed or any(record and not record.startswith(b"?? ") for record in records),
        untracked=bool(untracked),
    )


def _has_unmerged_commits(repo_path: str, base_commit: Any, head: str) -> bool:
    """Compare the inspected HEAD with a pinned commit, never a moving ref."""
    if (
        not isinstance(base_commit, str)
        or len(base_commit) != len(head)
        or re.fullmatch(r"[0-9a-f]+", base_commit) is None
        or _run_git(repo_path, ["cat-file", "-t", base_commit]) != b"commit\n"
    ):
        raise ValueError("expected a full base commit ID in this repository")
    count = _run_git(repo_path, ["rev-list", "--count", f"{base_commit}..{head}", "--"])
    if not re.fullmatch(rb"(0|[1-9][0-9]*)\n", count):
        raise ValueError("invalid Git revision count")
    if _run_git(repo_path, ["rev-parse", "--verify", "HEAD^{commit}"]) != f"{head}\n".encode():
        raise ValueError("HEAD changed during Git inspection")
    return count != b"0\n"


def _compute_worktree_snapshot_tree(repo_path: str, inventory: _GitInventory) -> str:
    """Capture tracked files and non-ignored untracked files without staging for the worker."""
    if inventory.disk is None:
        raise ValueError("ambiguous worktree path spelling")
    with tempfile.TemporaryDirectory(prefix="epsilon-safe-renewal-idx-") as tmpdir:
        env = {"GIT_INDEX_FILE": str(Path(tmpdir) / "index")}
        # Start with HEAD so tracked paths remain tracked even under new ignore
        # rules. Overlay the real index to include force-added ignored files too.
        _run_git(repo_path, ["read-tree", inventory.head], extra_env=env)
        _run_git(
            repo_path,
            ["update-index", "--add", "--replace", "-z", "--index-info"],
            extra_env=env,
            data=inventory.index_info,
        )
        _run_git(repo_path, ["add", "-A"], extra_env=env)
        tree = _run_git(repo_path, ["write-tree"], extra_env=env).strip().decode("ascii")

    # Git can retain a tracked path's old spelling or mode in a seeded index.
    # Require the tree itself to reproduce every observed path, mode and blob.
    saved: _TreeEntries = {}
    for entry in _run_git(repo_path, ["ls-tree", "-r", "-z", tree]).split(b"\0"):
        if entry:
            metadata, path = entry.split(b"\t", 1)
            mode, _, oid = metadata.split()
            saved[path] = (mode, oid)
    if saved != inventory.disk:
        raise ValueError("snapshot does not match worktree files")

    # A single snapshot cannot retain two different edits to the same path.
    # Compare against the untouched worker index, including staged deletions.
    def changed_in_index(base: str) -> set[bytes]:
        paths = _run_git(
            repo_path, ["diff", "--cached", "--no-renames", "--name-only", "-z", base, "--"]
        )
        return set(paths.split(b"\0")) - {b""}

    if changed_in_index(inventory.head) & changed_in_index(tree):
        raise ValueError("snapshot would omit staged changes")
    return tree


def _verify_git_preservation_proof(
    *,
    repo_path: str | None,
    inventory: _GitInventory | None,
    proof: Mapping[str, Any],
    dirty_files_present: bool,
    unmerged_commits: bool,
) -> bool:
    """Mechanically verify a preservation proof against real git repo state."""
    kind = proof["kind"]
    ref = proof["ref"]
    if not proof["verified"] or repo_path is None or inventory is None or not _is_safe_git_ref(ref):
        return False

    if dirty_files_present and kind not in DIRTY_PRESERVATION_KINDS:
        return False

    try:
        commit = _run_git(repo_path, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).strip()
        if not commit:
            return False
        commit_sha = commit.decode("ascii")
        if kind in DIRTY_PRESERVATION_KINDS:
            saved = _run_git(repo_path, ["rev-parse", "--verify", f"{commit_sha}^{{tree}}"])
            live = _compute_worktree_snapshot_tree(repo_path, inventory)
            if not live or saved.strip().decode("ascii") != live:
                return False
        if unmerged_commits:
            _run_git(repo_path, ["merge-base", "--is-ancestor", inventory.head, commit_sha])
    except (OSError, ValueError):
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
    if not _is_swarm_member_name(worker_name):
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
    # Trim only for the self-acknowledgment diagnostic.
    worker_name_clean = worker_name.strip() if _is_non_empty_str(worker_name) else None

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
    inventory = None
    if "base_commit" in workspace and repo_path is None:
        _add_reason(reasons, ReasonCode.MALFORMED_STATE)
        return
    if repo_path is not None:
        try:
            if "base_commit" in workspace and str(_resolve_worktree_path(repo_path)) != repo_path:
                raise ValueError("expected the canonical path recorded at capture")
            inventory = _inspect_real_git_status(repo_path)
            if "base_commit" in workspace:
                # Legacy snapshots carry only the flag. Never clear a reported risk.
                ahead = _has_unmerged_commits(repo_path, workspace["base_commit"], inventory.head)
                unmerged_commits = unmerged_commits or ahead
        except (OSError, ValueError):
            _add_reason(reasons, ReasonCode.MALFORMED_STATE)
            return
        effective_uncommitted = effective_uncommitted or inventory.uncommitted
        effective_untracked = effective_untracked or inventory.untracked

    dirty_files_present = effective_uncommitted or effective_untracked or is_dirty

    if proof is not None:
        proof_ok = _verify_git_preservation_proof(
            repo_path=repo_path,
            inventory=inventory,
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
            if isinstance(acknowledged_by, str) and acknowledged_by.strip() == worker_name:
                handoff_self_acknowledged = True
            elif _is_swarm_member_name(acknowledged_by):
                handoff_acknowledged = True
            else:
                _add_reason(reasons, ReasonCode.MALFORMED_STATE)
                return None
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
        claim, cooldown, and budget fields. Only workspace.base_commit may be
        omitted for legacy and synthetic snapshots. Other missing fields fail
        closed with MALFORMED_STATE:
          - worker: {"name": str, "state": "working"|"waiting"|"stopped"|"killed"}
          - workspace: {
                "mode": "inherit"|"worktree"|"fork",
                "repo_path": str | None,
                "base_commit": str,  # full Git commit ID, requires repo_path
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
