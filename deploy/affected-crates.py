#!/usr/bin/env python3
"""Fail-closed crate-scoped test selector & dev-client feature-isolation guard.

Driven directly from `cargo metadata --no-deps --format-version=1` so the
dependency graph never drifts from Cargo.toml.

Rules (docs/planning/rust-build-and-crate-plan.md, RT-5 / RT-12 / RT-13):
  - Docs allowlist ONLY: `docs/**`, `*.md` outside `crates/`, `changelog.d/**`.
  - Any changed file outside `crates/<member>/` and outside the docs allowlist
    (including Cargo.toml, Cargo.lock, rust-toolchain.toml, deny.toml, .cargo/**,
    deploy/**, .github/**, crates/patches/**) fails closed to `--workspace`.
  - Any git diff / merge-base / cargo metadata error fails closed to `--workspace`.
  - Reverse dependency walk includes `normal`, `build`, AND `dev` dependency edges.
  - `--check-dev-client-isolation` (RT-12a) verifies no workspace crate enables
    `dev-client` unconditionally in normal/build `[dependencies]` and that only
    `hogman-cli`'s own `dev-client` feature forwards `dev-client` to other crates.

Python 3.9+ compatible, stdlib-only.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

DEFAULT_BASE_CANDIDATES = ("origin/dev", "dev", "origin/main", "main")


def _strip_dot_slash(relpath: str) -> str:
    p = relpath
    while p.startswith("./"):
        p = p[2:]
    return p


def is_docs_only_path(relpath: str) -> bool:
    """Explicit docs allowlist (RT-13a). Everything else is non-docs."""
    p = _strip_dot_slash(relpath)
    if p.startswith("docs/") or p.startswith("changelog.d/"):
        return True
    if p.endswith(".md") and not p.startswith("crates/"):
        return True
    return False


def load_cargo_metadata(repo_root: Path) -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version=1"],
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cargo metadata failed (exit {proc.returncode}): {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def extract_workspace_graph(
    meta: dict, repo_root: Path
) -> Tuple[Dict[str, str], Dict[str, Set[str]], List[str]]:
    """Return (crate_rel_dir -> crate_name, reverse_deps[dep] -> {dependents}, sorted_all_names)."""
    ws_ids = set(meta.get("workspace_members") or [])
    packages = [p for p in (meta.get("packages") or []) if p.get("id") in ws_ids]
    if not packages:
        raise RuntimeError("cargo metadata returned no workspace members")

    ws_names = {p["name"] for p in packages}
    dir_to_name: Dict[str, str] = {}
    rev_deps: Dict[str, Set[str]] = defaultdict(set)
    resolved_root = repo_root.resolve()

    for p in packages:
        name = p["name"]
        manifest_path = Path(p["manifest_path"]).resolve()
        crate_dir = manifest_path.parent
        try:
            rel_dir = crate_dir.relative_to(resolved_root).as_posix()
        except ValueError:
            # Fallback if cargo metadata returned a non-symlink-resolved path
            rel_dir = Path(p["manifest_path"]).parent.relative_to(repo_root).as_posix()
        rel_dir = rel_dir.rstrip("/")
        dir_to_name[rel_dir] = name

        # Include normal (kind=None), build, AND dev edges (RT-5a).
        for dep in p.get("dependencies") or []:
            dep_name = dep.get("name")
            if dep_name in ws_names and dep_name != name:
                rev_deps[dep_name].add(name)

    return dir_to_name, rev_deps, sorted(ws_names)


def resolve_base_ref(repo_root: Path, requested_base: Optional[str]) -> Optional[str]:
    candidates = (requested_base,) if requested_base else DEFAULT_BASE_CANDIDATES
    for ref in candidates:
        if not ref:
            continue
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            cwd=str(repo_root),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode == 0:
            return ref
    return None


def git_changed_files(
    repo_root: Path, base_ref: str, head_ref: Optional[str], include_working_tree: bool
) -> List[str]:
    """Compute changed files via three-dot merge-base diff (RT-5b)."""
    if head_ref:
        cmd = ["git", "diff", "--name-only", f"{base_ref}...{head_ref}"]
    else:
        # Find explicit merge-base so working-tree changes against base_ref work reliably.
        mb = subprocess.run(
            ["git", "merge-base", base_ref, "HEAD"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if mb.returncode != 0 or not mb.stdout.strip():
            raise RuntimeError(f"git merge-base {base_ref} HEAD failed: {mb.stderr.strip()}")
        merge_base = mb.stdout.strip()
        cmd = ["git", "diff", "--name-only", merge_base] if include_working_tree else [
            "git", "diff", "--name-only", f"{merge_base}..HEAD"
        ]

    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {proc.stderr.strip()}")
    files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]

    if include_working_tree and not head_ref:
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=str(repo_root),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if untracked.returncode != 0:
            raise RuntimeError(f"git ls-files failed: {untracked.stderr.strip()}")
        files.extend(line.strip() for line in untracked.stdout.splitlines() if line.strip())

    return sorted(set(files))


def select_affected_crates(
    changed_files: Sequence[str],
    dir_to_name: Dict[str, str],
    rev_deps: Dict[str, Set[str]],
    all_crates: Sequence[str],
) -> dict:
    """Pure selection function (unit-tested directly)."""
    if not changed_files:
        return {
            "mode": "workspace",
            "reason": "no changed files detected (fail-closed)",
            "direct": [],
            "crates": list(all_crates),
        }

    # Sort crate dirs longest-first to avoid prefix ambiguity.
    sorted_dirs = sorted(dir_to_name.items(), key=lambda kv: len(kv[0]), reverse=True)

    direct: Set[str] = set()
    docs_only_count = 0
    for raw in changed_files:
        p = _strip_dot_slash(raw)
        if is_docs_only_path(p):
            docs_only_count += 1
            continue

        matched_crate: Optional[str] = None
        for cdir, cname in sorted_dirs:
            if p == cdir or p.startswith(cdir + "/"):
                matched_crate = cname
                break

        if matched_crate is None:
            return {
                "mode": "workspace",
                "reason": f"non-crate global path changed: {p}",
                "direct": [],
                "crates": list(all_crates),
            }
        direct.add(matched_crate)

    if not direct and docs_only_count == len(changed_files):
        return {
            "mode": "none",
            "reason": "docs-only change (explicit allowlist)",
            "direct": [],
            "crates": [],
        }

    # BFS over reverse dependencies (normal + build + dev).
    affected: Set[str] = set(direct)
    q = deque(direct)
    while q:
        cur = q.popleft()
        for parent in rev_deps.get(cur, ()):
            if parent not in affected:
                affected.add(parent)
                q.append(parent)

    sorted_affected = sorted(affected)
    if len(sorted_affected) == len(all_crates):
        return {
            "mode": "workspace",
            "reason": f"transitive impact covers all {len(all_crates)} workspace crates",
            "direct": sorted(direct),
            "crates": sorted_affected,
        }

    return {
        "mode": "packages",
        "reason": f"direct={sorted(direct)} -> affected={sorted_affected}",
        "direct": sorted(direct),
        "crates": sorted_affected,
    }


def check_dev_client_isolation(meta: dict) -> List[str]:
    """Enforce RT-12a + test-support containment (#6523/#6533) across workspace crates.

    Checks:
      1. No workspace crate may unconditionally enable `dev-client` in any
         normal or build `[dependencies]` entry on another workspace crate.
      2. Only `hogman-cli`'s own `dev-client` feature may enable `<crate>/dev-client`
         (or `dep:<crate>/dev-client`, `<crate>?/dev-client`) on other workspace crates.
      3. No workspace crate (including `hogman-cli`) may have its `default` feature
         transitively reach `dev-client` (bare or `<crate>/dev-client`).
      4. No workspace crate may depend on `hogman-test-support` in normal/build
         `[dependencies]`, enable `test-support` on any workspace crate in normal/build
         `[dependencies]`, or enable `test-support` / `<crate>/test-support` via any
         crate feature (including `default` transitively). Both `hogman-test-support`
         and `<crate>/test-support` are restricted strictly to `[dev-dependencies]`.
    """
    violations: List[str] = []
    ws_ids = set(meta.get("workspace_members") or [])
    packages = [p for p in (meta.get("packages") or []) if p.get("id") in ws_ids]
    ws_names = {p["name"] for p in packages}

    for p in packages:
        pkg_name = p["name"]
        for dep in p.get("dependencies") or []:
            dep_name = dep.get("name")
            if dep_name not in ws_names:
                continue
            kind = dep.get("kind")  # None = normal, "build", "dev"
            dep_feats = dep.get("features") or []
            if kind in (None, "build") and "dev-client" in dep_feats:
                violations.append(
                    f"{pkg_name}: unconditional dev-client feature on {kind or 'normal'} dependency {dep_name}"
                )
            if kind in (None, "build") and dep_name == "hogman-test-support":
                violations.append(
                    f"{pkg_name}: {kind or 'normal'} dependency on hogman-test-support (must be [dev-dependencies] only)"
                )
            if kind in (None, "build") and "test-support" in dep_feats:
                violations.append(
                    f"{pkg_name}: unconditional test-support feature on {kind or 'normal'} dependency {dep_name} (must be [dev-dependencies] only)"
                )

        features_map = p.get("features") or {}
        for feat_name, feat_deps in features_map.items():
            for item in feat_deps:
                if "/dev-client" in item:
                    target_crate = item.split("/", 1)[0].removeprefix("dep:").rstrip("?")
                    if target_crate in ws_names and not (
                        pkg_name == "hogman-cli" and feat_name == "dev-client"
                    ):
                        violations.append(
                            f"{pkg_name}: feature '{feat_name}' enables '{item}' (only hogman-cli's dev-client feature may forward dev-client)"
                        )
                if "/test-support" in item:
                    target_crate = item.split("/", 1)[0].removeprefix("dep:").rstrip("?")
                    if target_crate in ws_names:
                        violations.append(
                            f"{pkg_name}: feature '{feat_name}' enables '{item}' (test-support must be [dev-dependencies] only)"
                        )

        # Expand EVERY feature transitively within this crate's own feature table (I-171):
        # no alias feature (including `default`) may transitively reach `dev-client`
        # (other than `dev-client` itself) or `test-support` (other than `test-support` itself).
        for feat_name in features_map:
            seen_feats: Set[str] = {feat_name}
            q: deque[str] = deque([feat_name])
            while q:
                cur = q.popleft()
                for item in features_map.get(cur) or []:
                    if item == "dev-client" and feat_name != "dev-client":
                        violations.append(
                            f"{pkg_name}: feature '{feat_name}' transitively enables 'dev-client'"
                        )
                    elif item == "test-support" and feat_name != "test-support":
                        violations.append(
                            f"{pkg_name}: feature '{feat_name}' transitively enables 'test-support'"
                        )
                    elif "/dev-client" in item:
                        target_crate = item.split("/", 1)[0].removeprefix("dep:").rstrip("?")
                        if target_crate in ws_names and not (
                            pkg_name == "hogman-cli" and feat_name == "dev-client"
                        ):
                            violations.append(
                                f"{pkg_name}: feature '{feat_name}' transitively enables '{item}'"
                            )
                    elif "/test-support" in item:
                        target_crate = item.split("/", 1)[0].removeprefix("dep:").rstrip("?")
                        if target_crate in ws_names:
                            violations.append(
                                f"{pkg_name}: feature '{feat_name}' transitively enables '{item}'"
                            )
                    elif item in features_map and item not in seen_feats:
                        seen_feats.add(item)
                        q.append(item)

    return violations


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed Cargo workspace crate selector & dev-client feature guard."
    )
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--base", default=None, help="Base git ref (default: origin/dev, dev, origin/main, main)")
    parser.add_argument("--head", default=None, help="Head git ref (for CI three-dot base...head diffs)")
    parser.add_argument(
        "--commits-only",
        action="store_true",
        help="Diff base...HEAD only (ignore unstaged/untracked working-tree files)",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        default=None,
        help="Explicit list of changed repo-relative paths (skips git diff)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "args", "packages"),
        default="json",
        help="Output format: json (default), args ('--workspace' or '-p a -p b'), or packages (one per line)",
    )
    parser.add_argument(
        "--check-dev-client-isolation",
        action="store_true",
        help="Verify RT-12a dev-client feature-unification isolation across workspace crates",
    )
    args = parser.parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    if args.check_dev_client_isolation:
        try:
            meta = load_cargo_metadata(repo_root)
        except Exception as exc:
            print(f"affected-crates: {exc}", file=sys.stderr)
            return 1
        violations = check_dev_client_isolation(meta)
        if violations:
            print("dev-client feature-isolation check FAILED (RT-12a):", file=sys.stderr)
            for v in violations:
                print(f"  - {v}", file=sys.stderr)
            return 1
        print("dev-client feature-isolation check OK")
        return 0

    # Fail closed on any metadata or git error (RT-13a).
    try:
        meta = load_cargo_metadata(repo_root)
        dir_to_name, rev_deps, all_crates = extract_workspace_graph(meta, repo_root)
    except Exception as exc:
        result = {
            "mode": "workspace",
            "reason": f"metadata error (fail-closed): {exc}",
            "direct": [],
            "crates": [],
        }
        return _emit(result, args.format)

    try:
        if args.files is not None:
            changed = list(args.files)
        else:
            base_ref = resolve_base_ref(repo_root, args.base)
            if not base_ref:
                raise RuntimeError("no base git ref found")
            changed = git_changed_files(
                repo_root,
                base_ref=base_ref,
                head_ref=args.head,
                include_working_tree=not args.commits_only,
            )
        result = select_affected_crates(changed, dir_to_name, rev_deps, all_crates)
    except Exception as exc:
        result = {
            "mode": "workspace",
            "reason": f"git diff error (fail-closed): {exc}",
            "direct": [],
            "crates": list(all_crates),
        }

    return _emit(result, args.format)


def _emit(result: dict, fmt: str) -> int:
    if fmt == "json":
        print(json.dumps(result))
    elif fmt == "args":
        if result["mode"] == "none":
            print("")
        elif result["mode"] == "workspace":
            print("--workspace")
        else:
            print(" ".join(f"-p {c}" for c in result["crates"]))
    elif fmt == "packages":
        for c in result["crates"]:
            print(c)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
