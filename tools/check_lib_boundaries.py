#!/usr/bin/env python3
"""Mechanical boundary guard for workspace `libs/` crates.

Usage:
    python3 tools/check_lib_boundaries.py <repo-root>
    python3 tools/check_lib_boundaries.py --selftest

Enforces fail-closed invariants on every `libs/**/Cargo.toml`:
  1. Every `libs/**` directory containing `Cargo.toml` (recursively, skipping `target/` and
     hidden directories) is listed in root `[workspace].members`.
  2. Every `libs/**/Cargo.toml` `[package].name` does NOT start with `epsilon-` (after
     normalizing `_` to `-` and lowercasing).
  3. Recursively collects all package names under `crates/**/Cargo.toml` and any
     `[workspace.dependencies]` entries whose `path` resolves under `crates/`.
  4. Inspects `[dependencies]`, `[dev-dependencies]`, `[dev_dependencies]`,
     `[build-dependencies]`, `[build_dependencies]`, and all corresponding
     `[target.<cfg>.*]` tables:
       - Rejects any dependency whose normalized key or `package` is in `crates/**` or
         starts with `epsilon-`.
       - Rejects any `workspace = true` dependency whose `[workspace.dependencies]` entry points
         into `crates/` (or outside discovered workspace `libs/` crates if path-based).
       - Rejects any `path` dependency that does not resolve to a discovered workspace `libs` crate.
  5. Verifies there are no dependency cycles among `libs/**` crates.
"""

from __future__ import annotations

import pathlib
import sys
import tempfile
import tomllib
from typing import Any

DEP_TABLES = (
    "dependencies",
    "dev-dependencies",
    "dev_dependencies",
    "build-dependencies",
    "build_dependencies",
)


def _norm_pkg_name(name: str) -> str:
    return name.replace("_", "-").lower()


def _discover_manifests(base: pathlib.Path) -> list[pathlib.Path]:
    """Recursively discover all Cargo.toml manifests under `base`,
    skipping `target/` directories and hidden directories (starting with `.`).
    """
    manifests: list[pathlib.Path] = []
    if not base.is_dir():
        return manifests

    def walk(cur: pathlib.Path) -> None:
        manifest = cur / "Cargo.toml"
        if manifest.is_file():
            manifests.append(manifest)
        try:
            entries = sorted(cur.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            if entry.is_symlink() or not entry.is_dir():
                continue
            if entry.name == "target" or entry.name.startswith("."):
                continue
            walk(entry)

    walk(base)
    return manifests


def _norm_rel(raw: str) -> str:
    p = raw.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p.rstrip("/")


def _is_under(path: pathlib.Path, parent: pathlib.Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _load_toml(path: pathlib.Path, violations: list[str]) -> dict[str, Any] | None:
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except Exception as exc:
        violations.append(f"{path}: failed to parse TOML: {exc}")
        return None
    if not isinstance(data, dict):
        violations.append(f"{path}: TOML root must be a table")
        return None
    return data


def _iter_dep_tables(manifest: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    tables: list[tuple[str, dict[str, Any]]] = []
    for table_name in DEP_TABLES:
        tbl = manifest.get(table_name)
        if isinstance(tbl, dict):
            tables.append((table_name, tbl))
    target_tbl = manifest.get("target")
    if isinstance(target_tbl, dict):
        for cfg in sorted(target_tbl.keys()):
            cfg_val = target_tbl[cfg]
            if not isinstance(cfg_val, dict):
                continue
            for table_name in DEP_TABLES:
                tbl = cfg_val.get(table_name)
                if isinstance(tbl, dict):
                    tables.append((f"target.{cfg}.{table_name}", tbl))
    return tables


def _detect_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    # Deterministic DFS over sorted nodes and sorted edges.
    state: dict[str, int] = {}  # 0 = unvisited, 1 = visiting, 2 = visited
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycle_keys: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph.get(node, ())):
            st = state.get(nxt, 0)
            if st == 1:
                idx = stack.index(nxt)
                cyc = stack[idx:] + [nxt]
                # Canonicalize rotation to avoid duplicate reports.
                body = cyc[:-1]
                min_i = min(range(len(body)), key=lambda i: body[i])
                canon = tuple(body[min_i:] + body[:min_i])
                if canon not in seen_cycle_keys:
                    seen_cycle_keys.add(canon)
                    cycles.append(list(canon) + [canon[0]])
            elif st == 0 and nxt in graph:
                dfs(nxt)
        stack.pop()
        state[node] = 2

    for node in sorted(graph.keys()):
        if state.get(node, 0) == 0:
            dfs(node)
    return cycles


def check_repo(repo_root: pathlib.Path) -> tuple[bool, int, list[str]]:
    """Return `(passed, lib_count, violations)`."""
    root = repo_root.resolve()
    violations: list[str] = []

    root_manifest_path = root / "Cargo.toml"
    if not root_manifest_path.is_file():
        violations.append(f"missing root Cargo.toml at {root_manifest_path}")
        return False, 0, violations

    root_manifest = _load_toml(root_manifest_path, violations)
    if root_manifest is None:
        return False, 0, violations

    workspace = root_manifest.get("workspace")
    if not isinstance(workspace, dict):
        violations.append("root Cargo.toml is missing [workspace] table")
        return False, 0, violations

    raw_members = workspace.get("members", [])
    if not isinstance(raw_members, list) or not all(isinstance(m, str) for m in raw_members):
        violations.append("root Cargo.toml [workspace].members must be a list of strings")
        return False, 0, violations
    members_set = {_norm_rel(m) for m in raw_members}

    crates_root = (root / "crates").resolve()
    libs_root = (root / "libs").resolve()

    # Recursively collect all Cargo package names under `crates/**/Cargo.toml`.
    crates_pkg_names: set[str] = set()
    for manifest_p in _discover_manifests(crates_root):
        rel_crate_manifest = _norm_rel(manifest_p.relative_to(root).as_posix())
        data = _load_toml(manifest_p, violations)
        if data is None:
            continue
        pkg = data.get("package")
        pkg_name = pkg.get("name") if isinstance(pkg, dict) else None
        if isinstance(pkg_name, str) and pkg_name:
            crates_pkg_names.add(_norm_pkg_name(pkg_name))
        else:
            violations.append(f"{rel_crate_manifest}: missing [package].name")

    # Inspect `[workspace.dependencies]`.
    ws_deps_raw = workspace.get("dependencies", {})
    if not isinstance(ws_deps_raw, dict):
        violations.append("root Cargo.toml [workspace.dependencies] must be a table")
        ws_deps_raw = {}

    ws_deps_into_crates: set[str] = set()
    ws_deps_outside_libs: dict[str, str] = {}
    ws_deps_to_lib_dir: dict[str, pathlib.Path] = {}

    for dep_key, dep_spec in sorted(ws_deps_raw.items()):
        norm_dep_key = _norm_pkg_name(dep_key)
        if isinstance(dep_spec, dict):
            pkg_override = dep_spec.get("package")
            norm_pkg_override = (
                _norm_pkg_name(pkg_override) if isinstance(pkg_override, str) else None
            )
            if norm_dep_key in crates_pkg_names or (
                norm_pkg_override is not None and norm_pkg_override in crates_pkg_names
            ):
                ws_deps_into_crates.add(dep_key)
            if norm_dep_key.startswith("epsilon-") or (
                norm_pkg_override is not None and norm_pkg_override.startswith("epsilon-")
            ):
                ws_deps_into_crates.add(dep_key)
            raw_path = dep_spec.get("path")
            if isinstance(raw_path, str):
                resolved = (root / raw_path).resolve()
                if _is_under(resolved, crates_root):
                    ws_deps_into_crates.add(dep_key)
                elif _is_under(resolved, libs_root) and resolved != libs_root:
                    ws_deps_to_lib_dir[dep_key] = resolved
                else:
                    ws_deps_outside_libs[dep_key] = raw_path
        else:
            if norm_dep_key in crates_pkg_names or norm_dep_key.startswith("epsilon-"):
                ws_deps_into_crates.add(dep_key)

    # Recursively discover all `libs/**/Cargo.toml` manifests.
    lib_entries: list[tuple[str, str, pathlib.Path, dict[str, Any]]] = []
    lib_dir_to_pkg: dict[pathlib.Path, str] = {}
    pkg_to_lib_dir: dict[str, pathlib.Path] = {}
    workspace_lib_dirs: set[pathlib.Path] = set()

    for manifest_p in _discover_manifests(libs_root):
        resolved_dir = manifest_p.parent.resolve()
        rel_member = _norm_rel(resolved_dir.relative_to(root).as_posix())
        rel_manifest = f"{rel_member}/Cargo.toml"
        is_ws_member = rel_member in members_set
        if not is_ws_member:
            violations.append(
                f"{rel_manifest}: not listed in root Cargo.toml [workspace].members"
            )
        else:
            workspace_lib_dirs.add(resolved_dir)
        data = _load_toml(manifest_p, violations)
        if data is None:
            continue
        pkg = data.get("package")
        pkg_name = pkg.get("name") if isinstance(pkg, dict) else None
        if not isinstance(pkg_name, str) or not pkg_name:
            violations.append(f"{rel_manifest}: missing [package].name")
            continue
        norm_pkg = _norm_pkg_name(pkg_name)
        if norm_pkg.startswith("epsilon-"):
            violations.append(
                f"{rel_manifest}: [package].name '{pkg_name}' must not start with 'epsilon-'"
            )
        if norm_pkg in pkg_to_lib_dir:
            violations.append(
                f"{rel_manifest}: duplicate lib package name '{pkg_name}'"
            )
        lib_dir_to_pkg[resolved_dir] = norm_pkg
        pkg_to_lib_dir[norm_pkg] = resolved_dir
        lib_entries.append((norm_pkg, rel_manifest, resolved_dir, data))

    # Build lib dependency graph and validate every dependency entry.
    lib_graph: dict[str, set[str]] = {norm_pkg: set() for norm_pkg, _, _, _ in lib_entries}

    for norm_pkg, rel_manifest, lib_dir, manifest in lib_entries:
        for table_label, dep_table in _iter_dep_tables(manifest):
            for dep_key in sorted(dep_table.keys()):
                dep_spec = dep_table[dep_key]
                pkg_override: str | None = None
                if isinstance(dep_spec, dict):
                    raw_pkg = dep_spec.get("package")
                    if isinstance(raw_pkg, str):
                        pkg_override = raw_pkg

                # Check 4a: normalized key or `package` override is in `crates/**` or starts with `epsilon-`.
                for candidate_label, candidate in (
                    ("dependency", dep_key),
                    ("package", pkg_override),
                ):
                    if candidate is None:
                        continue
                    norm_candidate = _norm_pkg_name(candidate)
                    if norm_candidate.startswith("epsilon-"):
                        violations.append(
                            f"{rel_manifest} [{table_label}].{dep_key}: "
                            f"{candidate_label} '{candidate}' must not start with 'epsilon-'"
                        )
                    elif norm_candidate in crates_pkg_names:
                        violations.append(
                            f"{rel_manifest} [{table_label}].{dep_key}: "
                            f"{candidate_label} '{candidate}' belongs to crates/*"
                        )

                if not isinstance(dep_spec, dict):
                    # String version spec referencing another lib by name (rare, still track if known).
                    target_name = _norm_pkg_name(pkg_override or dep_key)
                    if target_name in lib_graph:
                        lib_graph[norm_pkg].add(target_name)
                    continue

                # Check 4b: `workspace = true` dependency pointing into `crates/` or outside workspace `libs/`.
                if dep_spec.get("workspace") is True:
                    ws_key = pkg_override or dep_key
                    # Cargo looks up `[workspace.dependencies]` by `dep_key` unless `package` is set;
                    # check both `dep_key` and `ws_key` fail-closed.
                    lookup_keys = [dep_key] if ws_key == dep_key else [dep_key, ws_key]
                    matched_ws = False
                    for k in lookup_keys:
                        if k in ws_deps_raw:
                            matched_ws = True
                        if k in ws_deps_into_crates:
                            violations.append(
                                f"{rel_manifest} [{table_label}].{dep_key}: "
                                f"workspace dependency '{k}' resolves into crates/*"
                            )
                        elif k in ws_deps_outside_libs:
                            violations.append(
                                f"{rel_manifest} [{table_label}].{dep_key}: "
                                f"workspace dependency '{k}' has path '{ws_deps_outside_libs[k]}' outside libs/"
                            )
                        elif k in ws_deps_to_lib_dir:
                            target_dir = ws_deps_to_lib_dir[k]
                            target_pkg = lib_dir_to_pkg.get(target_dir)
                            if target_pkg is not None:
                                lib_graph[norm_pkg].add(target_pkg)
                            if target_dir not in workspace_lib_dirs or target_pkg is None:
                                violations.append(
                                    f"{rel_manifest} [{table_label}].{dep_key}: "
                                    f"workspace dependency '{k}' does not point to a discovered workspace libs crate"
                                )
                    if not matched_ws:
                        violations.append(
                            f"{rel_manifest} [{table_label}].{dep_key}: "
                            f"workspace = true but '{dep_key}' is missing from root [workspace.dependencies]"
                        )

                # Check 4c: explicit `path` dependency must point to a discovered workspace `libs` crate.
                raw_path = dep_spec.get("path")
                if isinstance(raw_path, str):
                    resolved = (lib_dir / raw_path).resolve()
                    if _is_under(resolved, crates_root):
                        violations.append(
                            f"{rel_manifest} [{table_label}].{dep_key}: "
                            f"path '{raw_path}' points into crates/"
                        )
                    elif not (_is_under(resolved, libs_root) and resolved != libs_root):
                        violations.append(
                            f"{rel_manifest} [{table_label}].{dep_key}: "
                            f"path '{raw_path}' resolves outside libs/ ({resolved})"
                        )
                    else:
                        target_pkg = lib_dir_to_pkg.get(resolved)
                        if target_pkg is not None:
                            lib_graph[norm_pkg].add(target_pkg)
                        if resolved not in workspace_lib_dirs or target_pkg is None:
                            violations.append(
                                f"{rel_manifest} [{table_label}].{dep_key}: "
                                f"path '{raw_path}' does not point to a discovered workspace libs crate"
                            )

    # Check 5: No dependency cycles among `libs/*` crates.
    for cyc in _detect_cycles(lib_graph):
        violations.append(f"libs/* dependency cycle detected: {' -> '.join(cyc)}")

    return len(violations) == 0, len(lib_entries), violations


def _write_files(base: pathlib.Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def run_selftest() -> int:
    cases: list[tuple[str, bool, dict[str, str]]] = [
        (
            "clean_pass_with_lib_to_lib",
            True,
            {
                "Cargo.toml": """
[workspace]
resolver = "2"
members = ["crates/epsilon-app", "libs/alpha", "libs/beta"]

[workspace.dependencies]
epsilon-app = { path = "crates/epsilon-app" }
beta = { path = "libs/beta" }
serde = "1"
""",
                "crates/epsilon-app/Cargo.toml": """
[package]
name = "epsilon-app"
version = "0.1.0"
edition = "2024"
""",
                "libs/beta/Cargo.toml": """
[package]
name = "beta"
version = "0.1.0"
edition = "2024"

[dependencies]
serde = { workspace = true }
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"
edition = "2024"

[dependencies]
beta = { workspace = true }
beta_path = { package = "beta", path = "../beta" }
""",
            },
        ),
        (
            "direct_epsilon_dep_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/alpha"]
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
epsilon-proto = "0.1"
""",
            },
        ),
        (
            "workspace_dep_into_crates_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/internal-core", "libs/alpha"]

[workspace.dependencies]
internal-core = { path = "crates/internal-core" }
""",
                "crates/internal-core/Cargo.toml": """
[package]
name = "internal-core"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
internal-core = { workspace = true }
""",
            },
        ),
        (
            "dev_dependencies_leak_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/alpha"]

[workspace.dependencies]
epsilon-proto = { path = "crates/epsilon-proto" }
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dev-dependencies]
epsilon-proto = { workspace = true }
""",
            },
        ),
        (
            "target_dependencies_leak_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-core", "libs/alpha"]

[workspace.dependencies]
epsilon-core = { path = "crates/epsilon-core" }
""",
                "crates/epsilon-core/Cargo.toml": """
[package]
name = "epsilon-core"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[target.'cfg(unix)'.dependencies]
epsilon-core = { workspace = true }
""",
            },
        ),
        (
            "path_into_crates_leak_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/helper", "libs/alpha"]
""",
                "crates/helper/Cargo.toml": """
[package]
name = "helper"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
helper = { path = "../../crates/helper" }
""",
            },
        ),
        (
            "unlisted_lib_member_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto"]
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/orphan/Cargo.toml": """
[package]
name = "orphan"
version = "0.1.0"
""",
            },
        ),
        (
            "lib_named_epsilon_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["libs/bad-name"]
""",
                "libs/bad-name/Cargo.toml": """
[package]
name = "epsilon-bad"
version = "0.1.0"
""",
            },
        ),
        (
            "lib_dependency_cycle_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["libs/a", "libs/b"]

[workspace.dependencies]
a = { path = "libs/a" }
b = { path = "libs/b" }
""",
                "libs/a/Cargo.toml": """
[package]
name = "a"
version = "0.1.0"

[dependencies]
b = { workspace = true }
""",
                "libs/b/Cargo.toml": """
[package]
name = "b"
version = "0.1.0"

[dependencies]
a = { path = "../a" }
""",
            },
        ),
        (
            "build_dependencies_alias_leak_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/alpha"]
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[build-dependencies]
proto_alias = { package = "epsilon-proto", version = "0.1" }
""",
            },
        ),
        (
            "underscore_dev_dependencies_bypass_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/alpha"]

[workspace.dependencies]
epsilon-proto = { path = "crates/epsilon-proto" }
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dev_dependencies]
epsilon-proto = { workspace = true }
""",
            },
        ),
        (
            "target_underscore_build_dependencies_bypass_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-core", "libs/alpha"]

[workspace.dependencies]
epsilon-core = { path = "crates/epsilon-core" }
""",
                "crates/epsilon-core/Cargo.toml": """
[package]
name = "epsilon-core"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[target.'cfg(unix)'.build_dependencies]
epsilon-core = { workspace = true }
""",
            },
        ),
        (
            "nested_lib_epsilon_dep_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/sub/inner"]

[workspace.dependencies]
epsilon-proto = { path = "crates/epsilon-proto" }
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/sub/inner/Cargo.toml": """
[package]
name = "inner"
version = "0.1.0"

[dependencies]
epsilon-proto = { workspace = true }
""",
            },
        ),
        (
            "underscore_spelled_epsilon_proto_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-proto", "libs/alpha"]
""",
                "crates/epsilon-proto/Cargo.toml": """
[package]
name = "epsilon-proto"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
epsilon_proto = "0.1"
""",
            },
        ),
        (
            "path_to_undiscovered_hidden_lib_fail",
            False,
            {
                "Cargo.toml": """
[workspace]
members = ["libs/alpha"]
""",
                "libs/.hidden/sneaky/Cargo.toml": """
[package]
name = "sneaky"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
sneaky = { path = "../.hidden/sneaky" }
""",
            },
        ),
        (
            "clean_nested_lib_pass",
            True,
            {
                "Cargo.toml": """
[workspace]
members = ["crates/epsilon-app", "libs/sub/inner", "libs/alpha"]

[workspace.dependencies]
inner = { path = "libs/sub/inner" }
""",
                "crates/epsilon-app/Cargo.toml": """
[package]
name = "epsilon-app"
version = "0.1.0"
""",
                "libs/sub/inner/Cargo.toml": """
[package]
name = "inner"
version = "0.1.0"
""",
                "libs/alpha/Cargo.toml": """
[package]
name = "alpha"
version = "0.1.0"

[dependencies]
inner = { workspace = true }
""",
            },
        ),
    ]

    failures: list[str] = []
    for name, expected_pass, files in cases:
        with tempfile.TemporaryDirectory(prefix=f"lib-bound-{name}-") as td:
            root = pathlib.Path(td)
            _write_files(root, files)
            passed, _count, violations = check_repo(root)
            if passed != expected_pass:
                failures.append(
                    f"selftest case '{name}': expected pass={expected_pass}, got pass={passed} (violations={violations})"
                )

    if failures:
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        print(f"lib-boundaries: FAIL (selftest: {len(cases) - len(failures)}/{len(cases)} cases passed)")
        return 1

    print(f"lib-boundaries: PASS (selftest: {len(cases)}/{len(cases)} cases passed)")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(
            "Usage: check_lib_boundaries.py <repo-root> | --selftest",
            file=sys.stderr,
        )
        return 2

    arg = argv[1]
    if arg == "--selftest":
        return run_selftest()

    repo_root = pathlib.Path(arg)
    if not repo_root.is_dir():
        print(f"lib-boundaries: FAIL (not a directory: {arg})")
        return 1

    passed, lib_count, violations = check_repo(repo_root)
    if not passed:
        for v in violations:
            print(f"  - {v}")
        print(
            f"lib-boundaries: FAIL ({len(violations)} violation(s) across {lib_count} lib crate(s))"
        )
        return 1

    print(f"lib-boundaries: PASS ({lib_count} lib crate(s) checked, 0 violations)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
