#!/usr/bin/env python3
"""Fast, high-precision diff guards for galderwood/hogman.

Checks git diff (base...working-tree plus untracked non-ignored files by default,
or base...HEAD with --commits-only) for:
  1. Test integrity: net removal of #[test] / #[tokio::test] attributes or
     net addition of #[ignore] in modified Rust files (allows pure moves where
     total test count does not drop; requires explicit waiver with reason and
     @swinherd sign-off otherwise).
  2. Repository privacy / anonymity: local home paths, private overlay domains,
     and CGNAT overlay IPs in added lines, plus optional local-only patterns
     from `.git/info/privacy-extra-patterns` or `HOGMAN_PRIVACY_EXTRA_PATTERNS`.
  3. Hard-coded secrets: age secret keys, private key PEM blocks, GitHub tokens,
     Stripe live keys, webhook signing secrets, hskey secrets, AWS access keys,
     and Slack tokens in added lines.
  4. Fail-closed scanning: unscannable untracked files (> 5 MiB, symlinks,
     binary files, or unreadable/non-regular entries) always fail the check.

Python 3.9+ compatible, stdlib-only.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SELF_RELPATH = "deploy/check-diff-guards.py"
DEFAULT_BASE_CANDIDATES = ("origin/dev", "dev", "origin/main", "main")
MAX_UNTRACKED_BYTES = 5 * 1024 * 1024
EXTRA_PRIVACY_GIT_RELPATH = "info/privacy-extra-patterns"
EXTRA_PRIVACY_ENV = "HOGMAN_PRIVACY_EXTRA_PATTERNS"

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

TEST_ATTR_RE = re.compile(
    r"^\s*#\[\s*(?:(?:core|std)::prelude::v1::|tokio::)?test(?:\s*\([^)]*\))?\s*\]"
)
IGNORE_ATTR_RE = re.compile(
    r"^\s*#\[\s*ignore(?:\s*=\s*\"[^\"]*\"|\s*\([^)]*\))?\s*\]"
)

# Generic public-safe privacy rules constructed without embedding forbidden
# literals directly so repo-wide privacy greps stay clean.
PRIVACY_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    (
        "macos-home-path",
        re.compile(r"(?<![A-Za-z0-9_./-])/" + "Users" + r"/[A-Za-z0-9._-]+"),
    ),
    (
        "windows-home-path",
        re.compile(r"(?<![A-Za-z0-9_\\])C:\\" + "Users" + r"\\[A-Za-z0-9._-]+", re.I),
    ),
    (
        "linux-home-path",
        re.compile(r"(?<![A-Za-z0-9_./-])/" + "home" + r"/[A-Za-z0-9._-]+"),
    ),
    (
        "private-overlay-domain",
        re.compile(r"\b[a-z0-9-]+\." + "ts" + r"\." + r"net\b", re.I),
    ),
    (
        "cgnat-overlay-ip",
        re.compile(
            r"\b100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])"
            r"\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"
            r"\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
        ),
    ),
)

SECRET_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    (
        "age-secret-key",
        re.compile("AGE-SECRET-" + "KEY-"),
    ),
    (
        "private-key-pem",
        re.compile(
            "-----BEGIN (?:OPENSSH |EC |RSA |DSA |ED25519 |ENCRYPTED |)PRIVATE "
            + "KEY-----"
        ),
    ),
    (
        "github-classic-pat",
        re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{10,}\b"),
    ),
    (
        "github-oauth-token",
        re.compile(r"\b" + "gho" + r"_[A-Za-z0-9]{10,}\b"),
    ),
    (
        "github-fine-grained-pat",
        re.compile(r"\b" + "github_pat" + r"_[A-Za-z0-9_]{10,}\b"),
    ),
    (
        "stripe-live-secret",
        re.compile(r"\b" + "sk_live" + r"_[A-Za-z0-9]{8,}\b"),
    ),
    (
        "webhook-signing-secret",
        re.compile(r"\b" + "whsec" + r"_[A-Za-z0-9]{8,}\b"),
    ),
    (
        "hogman-secret-key",
        re.compile(r"\b" + "hskey" + r"-[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "aws-access-key-id",
        re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
    ),
    (
        "slack-token",
        re.compile(r"\b" + "xox" + r"[baprs]-[A-Za-z0-9-]{8,}\b"),
    ),
)


class DiffFile:
    """Added and removed lines for a single path in a diff."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.added: List[Tuple[int, str]] = []
        self.removed: List[Tuple[int, str]] = []


def _normalize_diff_path(raw: str) -> Optional[str]:
    raw = raw.strip()
    if raw == "/dev/null":
        return None
    if raw.startswith('"') and raw.endswith('"'):
        # Unquote simple C-escaped git paths.
        raw = raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if raw.startswith("a/") or raw.startswith("b/"):
        return raw[2:]
    return raw


def parse_unified_diff(diff_text: str) -> Dict[str, DiffFile]:
    """Parse `git diff -U0 --no-color` output into per-file added/removed lines."""
    files: Dict[str, DiffFile] = {}
    current_old_path: Optional[str] = None
    current: Optional[DiffFile] = None
    old_line = 0
    new_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_old_path = None
            current = None
            continue
        if raw_line.startswith("--- "):
            current_old_path = _normalize_diff_path(raw_line[4:])
            continue
        if raw_line.startswith("+++ "):
            new_path = _normalize_diff_path(raw_line[4:])
            target = new_path or current_old_path
            if target:
                if target not in files:
                    files[target] = DiffFile(target)
                current = files[target]
            else:
                current = None
            continue
        if raw_line.startswith("@@ "):
            m = HUNK_RE.match(raw_line)
            if m:
                old_line = int(m.group(1))
                new_line = int(m.group(2))
            continue
        if current is None:
            continue
        if raw_line.startswith("\\ "):
            # "\ No newline at end of file"
            continue
        if raw_line.startswith("+"):
            current.added.append((new_line, raw_line[1:]))
            new_line += 1
        elif raw_line.startswith("-"):
            current.removed.append((old_line, raw_line[1:]))
            old_line += 1
        elif raw_line.startswith(" "):
            old_line += 1
            new_line += 1

    return files


def compile_extra_privacy_patterns(
    raw_text: str, source: str
) -> List[Tuple[str, re.Pattern]]:
    """Compile newline-separated local privacy patterns (fail closed on bad regex)."""
    rules: List[Tuple[str, re.Pattern]] = []
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            pat = re.compile(stripped, re.I)
        except re.error as exc:
            raise RuntimeError(
                f"invalid privacy pattern in {source}:{lineno}: {exc}"
            ) from exc
        rules.append((f"extra:{source}:{lineno}", pat))
    return rules


def check_diff_files(
    diff_files: Dict[str, DiffFile],
    *,
    allow_test_removal: bool = False,
    waiver_reason: str = "",
    extra_privacy_rules: Sequence[Tuple[str, re.Pattern]] = (),
) -> Tuple[List[str], List[str]]:
    """Evaluate all diff guards.

    Returns `(errors, notes)`. Any non-empty `errors` list fails the check.
    """
    errors: List[str] = []
    notes: List[str] = []

    privacy_rules = tuple(PRIVACY_RULES) + tuple(extra_privacy_rules)

    removed_tests: List[Tuple[str, int, str]] = []
    added_tests: List[Tuple[str, int, str]] = []
    removed_ignores: List[Tuple[str, int, str]] = []
    added_ignores: List[Tuple[str, int, str]] = []

    for path in sorted(diff_files.keys()):
        entry = diff_files[path]
        is_rust = path.endswith(".rs")

        if is_rust:
            for lineno, text in entry.removed:
                if TEST_ATTR_RE.match(text):
                    removed_tests.append((path, lineno, text.strip()))
                if IGNORE_ATTR_RE.match(text):
                    removed_ignores.append((path, lineno, text.strip()))
            for lineno, text in entry.added:
                if TEST_ATTR_RE.match(text):
                    added_tests.append((path, lineno, text.strip()))
                if IGNORE_ATTR_RE.match(text):
                    added_ignores.append((path, lineno, text.strip()))

        if path == SELF_RELPATH:
            continue

        for lineno, text in entry.added:
            for rule_name, pattern in privacy_rules:
                match = pattern.search(text)
                if match:
                    errors.append(
                        f"[privacy:{rule_name}] {path}:{lineno}: forbidden pattern matched ({match.group(0)!r})"
                    )
            for rule_name, pattern in SECRET_RULES:
                if pattern.search(text):
                    errors.append(
                        f"[secret:{rule_name}] {path}:{lineno}: potential hard-coded secret detected (value redacted)"
                    )

    test_issues: List[str] = []
    if len(removed_tests) > len(added_tests):
        net_loss = len(removed_tests) - len(added_tests)
        locations = ", ".join(f"{p}:{ln}" for p, ln, _ in removed_tests)
        test_issues.append(
            f"[test-integrity] net removal of {net_loss} Rust test attribute(s) "
            f"(removed {len(removed_tests)}, added {len(added_tests)}): {locations}"
        )
    elif removed_tests:
        delta = len(added_tests) - len(removed_tests)
        notes.append(
            f"test-integrity: pure move/refactor OK (removed {len(removed_tests)}, "
            f"added {len(added_tests)} Rust test attributes; net +{delta})"
        )

    if len(added_ignores) > len(removed_ignores):
        net_ign = len(added_ignores) - len(removed_ignores)
        locations = ", ".join(f"{p}:{ln}" for p, ln, _ in added_ignores)
        test_issues.append(
            f"[test-integrity] net addition of {net_ign} #[ignore] attribute(s) "
            f"(added {len(added_ignores)}, removed {len(removed_ignores)}): {locations}"
        )

    if test_issues:
        clean_reason = waiver_reason.strip()
        if allow_test_removal:
            if len(clean_reason) < 5:
                errors.append(
                    "[test-integrity] waiver requested (--allow-test-removal / "
                    "ALLOW_TEST_REMOVAL=1) without a meaningful reason "
                    "(--reason or ALLOW_TEST_REMOVAL_REASON, >= 5 chars; requires @swinherd sign-off)"
                )
                errors.extend(test_issues)
            else:
                notes.append(
                    f"WAIVED test-integrity ({len(test_issues)} finding(s); reason: {clean_reason})"
                )
        else:
            errors.extend(test_issues)
            errors.append(
                "[test-integrity] pass --allow-test-removal --reason '<why>' "
                "(or ALLOW_TEST_REMOVAL=1 ALLOW_TEST_REMOVAL_REASON='<why>') "
                "with @swinherd sign-off if deleting or ignoring tests is intentional"
            )

    return errors, notes


def _run_git(repo_root: Path, args: Sequence[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo_root)] + list(args),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        check=False,
    )


def resolve_base_ref(repo_root: Path, explicit_base: Optional[str]) -> str:
    if explicit_base:
        proc = _run_git(repo_root, ["rev-parse", "--verify", "--quiet", explicit_base])
        if proc.returncode != 0:
            raise RuntimeError(f"base ref not found: {explicit_base!r}")
        return explicit_base

    for cand in DEFAULT_BASE_CANDIDATES:
        proc = _run_git(repo_root, ["rev-parse", "--verify", "--quiet", cand])
        if proc.returncode == 0:
            return cand

    raise RuntimeError(
        "could not auto-detect base ref (tried origin/dev, dev, origin/main, main); pass --base <ref>"
    )


def load_local_extra_privacy_rules(
    repo_root: Path,
    *,
    env_patterns: Optional[str] = None,
) -> List[Tuple[str, re.Pattern]]:
    """Load optional untracked local privacy patterns from git info file and env."""
    rules: List[Tuple[str, re.Pattern]] = []

    gp_proc = _run_git(repo_root, ["rev-parse", "--git-path", EXTRA_PRIVACY_GIT_RELPATH])
    if gp_proc.returncode == 0 and gp_proc.stdout.strip():
        raw_path = Path(gp_proc.stdout.strip())
        pattern_file = raw_path if raw_path.is_absolute() else (repo_root / raw_path)
        if pattern_file.exists() or pattern_file.is_symlink():
            try:
                content = pattern_file.read_text(encoding="utf-8")
            except OSError as exc:
                raise RuntimeError(
                    f"cannot read local privacy pattern file {pattern_file}: {exc}"
                ) from exc
            rules.extend(
                compile_extra_privacy_patterns(content, ".git/info/privacy-extra-patterns")
            )

    if env_patterns is None:
        env_patterns = os.environ.get(EXTRA_PRIVACY_ENV, "")
    if env_patterns:
        rules.extend(compile_extra_privacy_patterns(env_patterns, EXTRA_PRIVACY_ENV))

    return rules


def collect_repo_diff(
    repo_root: Path,
    base_ref: str,
    *,
    commits_only: bool = False,
) -> Tuple[Dict[str, DiffFile], List[str]]:
    mb_proc = _run_git(repo_root, ["merge-base", base_ref, "HEAD"])
    if mb_proc.returncode != 0:
        raise RuntimeError(
            f"git merge-base {base_ref} HEAD failed: {mb_proc.stderr.strip()}"
        )
    merge_base = mb_proc.stdout.strip()

    diff_args = ["diff", "-U0", "--no-color", "--no-ext-diff", "--no-renames", merge_base]
    if commits_only:
        diff_args.append("HEAD")

    diff_proc = _run_git(repo_root, diff_args)
    if diff_proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {diff_proc.stderr.strip()}")

    diff_files = parse_unified_diff(diff_proc.stdout)
    unscannable_errors: List[str] = []

    if not commits_only:
        untracked_proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "ls-files",
                "--others",
                "--exclude-standard",
                "-z",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if untracked_proc.returncode != 0:
            err_msg = untracked_proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git ls-files failed: {err_msg}")

        if untracked_proc.stdout:
            for raw_entry in untracked_proc.stdout.split(b"\0"):
                if not raw_entry:
                    continue
                rel = raw_entry.decode("utf-8", errors="surrogateescape")
                full = repo_root / rel
                if full.is_symlink():
                    unscannable_errors.append(
                        f"[unscannable] {rel}: untracked symlink cannot be scanned (fail closed)"
                    )
                    continue
                if not full.is_file():
                    unscannable_errors.append(
                        f"[unscannable] {rel}: untracked non-regular file cannot be scanned (fail closed)"
                    )
                    continue
                try:
                    size = full.stat().st_size
                except OSError as exc:
                    unscannable_errors.append(
                        f"[unscannable] {rel}: cannot stat untracked file: {exc} (fail closed)"
                    )
                    continue
                if size > MAX_UNTRACKED_BYTES:
                    unscannable_errors.append(
                        f"[unscannable] {rel}: untracked file is {size} bytes "
                        f"(exceeds {MAX_UNTRACKED_BYTES}-byte scan limit; fail closed)"
                    )
                    continue
                try:
                    data = full.read_bytes()
                except OSError as exc:
                    unscannable_errors.append(
                        f"[unscannable] {rel}: cannot read untracked file: {exc} (fail closed)"
                    )
                    continue
                if b"\0" in data:
                    unscannable_errors.append(
                        f"[unscannable] {rel}: binary untracked file (contains NUL byte) "
                        "cannot be text-scanned (fail closed)"
                    )
                    continue
                text = data.decode("utf-8", errors="replace")
                df = diff_files.setdefault(rel, DiffFile(rel))
                for idx, line in enumerate(text.splitlines(), start=1):
                    df.added.append((idx, line))

    return diff_files, unscannable_errors


def main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        description="High-precision diff guards (test integrity, privacy, secrets)."
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Base git ref to diff against (default: auto-detect origin/dev, dev, origin/main, main).",
    )
    parser.add_argument(
        "--commits-only",
        action="store_true",
        help="Inspect base...HEAD commits only (ignore uncommitted working tree changes).",
    )
    parser.add_argument(
        "--allow-test-removal",
        action="store_true",
        help="Waive test-integrity failures (requires --reason and @swinherd sign-off).",
    )
    parser.add_argument(
        "--reason",
        default="",
        help="Required reason when --allow-test-removal is set.",
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to git repository root (default: parent of deploy/).",
    )
    args = parser.parse_args(list(argv))

    repo_root = (
        Path(args.repo_root).resolve()
        if args.repo_root
        else Path(__file__).resolve().parent.parent
    )

    env_allow = os.environ.get("ALLOW_TEST_REMOVAL", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    allow_test_removal = args.allow_test_removal or env_allow
    waiver_reason = args.reason or os.environ.get("ALLOW_TEST_REMOVAL_REASON", "")

    try:
        base_ref = resolve_base_ref(repo_root, args.base)
        extra_privacy_rules = load_local_extra_privacy_rules(repo_root)
        diff_files, unscannable_errors = collect_repo_diff(
            repo_root, base_ref, commits_only=args.commits_only
        )
    except RuntimeError as exc:
        print(f"diff-guards: ERROR: {exc}", file=sys.stderr)
        return 2

    errors, notes = check_diff_files(
        diff_files,
        allow_test_removal=allow_test_removal,
        waiver_reason=waiver_reason,
        extra_privacy_rules=extra_privacy_rules,
    )
    errors = unscannable_errors + errors

    for note in notes:
        print(f"diff-guards: {note}")

    if errors:
        for err in errors:
            print(f"diff-guards: FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"diff-guards: OK (base={base_ref}, checked {len(diff_files)} changed file(s))"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
