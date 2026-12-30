#!/usr/bin/env python3
"""Fast, high-precision diff guards for galderwood/hogman.

Checks git diff (base...working-tree plus untracked non-ignored files by default,
or base...HEAD with --commits-only) for:
  1. Test integrity: net addition of #[ignore] attributes in modified Rust files
     fails closed (requires explicit waiver with reason and @swinherd sign-off);
     net removal of #[test] / #[tokio::test] attributes is reported as a
     non-blocking informational note for reviewer verification.
  2. Repository privacy / anonymity: local home paths, private overlay domains,
     and CGNAT overlay IPs in added lines, plus optional local-only patterns
     from `.git/info/privacy-extra-patterns` or `HOGMAN_PRIVACY_EXTRA_PATTERNS`.
  3. Hard-coded secrets: age secret keys, private key PEM blocks, GitHub tokens,
     Stripe live keys, webhook signing secrets, hskey secrets, AWS access keys,
     and Slack tokens in added lines.
  4. Fail-closed scanning: unscannable untracked files (> 5 MiB, symlinks,
     binary files, or unreadable/non-regular entries) always fail the check.
  5. Local patch integrity (`#5927`): verifies the exact pinned SHA-256 manifest
     of `crates/patches/netwatch` offline, and when the cached crates.io
     `netwatch-0.20.3.crate` is present in `$CARGO_HOME/registry/cache`, verifies
     its SHA-256 and asserts that ONLY the files documented in `PATCH.md` differ
     from upstream.

Python 3.9+ compatible, stdlib-only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SELF_RELPATH = "deploy/check-diff-guards.py"
DEFAULT_BASE_CANDIDATES = ("origin/dev", "dev", "origin/main", "main")
MAX_UNTRACKED_BYTES = 5 * 1024 * 1024
EXTRA_PRIVACY_GIT_RELPATH = "info/privacy-extra-patterns"
EXTRA_PRIVACY_ENV = "HOGMAN_PRIVACY_EXTRA_PATTERNS"

NETWATCH_PATCH_RELPATH = "crates/patches/netwatch"
NETWATCH_CRATE_VERSION = "0.20.3"
NETWATCH_CRATE_FILENAME = f"netwatch-{NETWATCH_CRATE_VERSION}.crate"
NETWATCH_CRATE_PREFIX = f"netwatch-{NETWATCH_CRATE_VERSION}/"
NETWATCH_UPSTREAM_CRATE_SHA256 = (
    "e3e277344dc7e07c1e91ed254bf5cbc944feb2ab523caa9a7067de21ac6a0c18"
)
# Exact files documented in crates/patches/netwatch/PATCH.md as modified vs upstream.
NETWATCH_ALLOWED_MODIFIED_FILES = frozenset({"Cargo.toml", "src/udp.rs"})
# Local-only documentation file inside crates/patches/netwatch (absent from crates.io tarball).
NETWATCH_LOCAL_ONLY_FILES = frozenset({"PATCH.md"})
# Cargo packaging metadata present in crates.io .crate archives but omitted from git patch tree.
NETWATCH_UPSTREAM_METADATA_FILES = frozenset(
    {".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml.orig"}
)
# Exact offline SHA-256 manifest of every file under crates/patches/netwatch (#5927).
# Any unreviewed edit, extra file, missing file, or symlink fails diff-guards immediately.
NETWATCH_PATCH_MANIFEST_SHA256: Dict[str, str] = {
    "Cargo.toml": "ab7f99150c36e727481527b8b31e416cd541fc6ed981f58f0311aae838a796d2",
    "PATCH.md": "9b801f3689b93f6c01bf740ba4b25168698c7e60e6ce4d1dcd20bcf13efd9069",
    "README.md": "76670f4d3477f9bfca3fffb6444d7319c7a84fd02819e6716e786784f236c71c",
    "build.rs": "195a11c3bbc64ffbaa6615d1393422052df67695c40671309a0c43d6beaf412f",
    "src/interfaces.rs": "049454984ccd1bb16ade3691d4aeec0c017dcabb0adc9cbdbcf8543958022faa",
    "src/interfaces/bsd.rs": "46fc5135cab132f4f68be1d44c764cf325896a980a91761629e1f04a192d2dc9",
    "src/interfaces/bsd/freebsd.rs": "31a99c4ff6f97d22322ffee234f1c78288c0b2582302d831522ac49a48c0825e",
    "src/interfaces/bsd/macos.rs": "24f4cc020e78571e8b442c61f7c9720911559611ea6c45ae1e58a9adf12d9f43",
    "src/interfaces/bsd/netbsd.rs": "111379c5a2759dca56357af92f1ffd54158f08cd7494b48d77e4ca439f7f8e71",
    "src/interfaces/bsd/openbsd.rs": "bcc771c8f9ba7df8b2ee0381c0bfd941c1db6f17ee4b8396fa362a6ece203781",
    "src/interfaces/illumos.rs": "2ceb992b4e6d88ac154a047a097a2ccb424ce7335ee989285b26c3970059d290",
    "src/interfaces/linux.rs": "d390f2077c87c37b5a978a60b1894410267638c9a26b6b38ea5481b9e1bc116a",
    "src/interfaces/netdev_impl.rs": "1209bf2f0437ae3c9f880dab031f4c202ba79d8586285d1e153c8b06edf06510",
    "src/interfaces/posix_minimal.rs": "e0c2361012c0ceefdef92ed7aa5ab536d894dad338a433120746f4c0d427bd90",
    "src/interfaces/wasm_browser.rs": "355958aea9cad7bb3f184834a1613654300b041ca8e030fef7303a679c1f64db",
    "src/interfaces/windows.rs": "e241fda1b3210d50b0e581b80f5e46594c07f2f5683603180872aa9b97a67ef3",
    "src/ip.rs": "81f2290304418503050515f9ad30143021d388705fe3ede743c5906a028ca5f0",
    "src/ip_family.rs": "d7702ea459b42a20f31af6ff36d4fcf9bb194119669c19860eaf9e3130ebe57b",
    "src/lib.rs": "22e09d663bb6e9077d2ceed05055d0633a80700fb7364a54589fc747da2bc281",
    "src/netmon.rs": "a9cf0c373572480e7b2353f25744c36f902abb87122a5463e3e2f3d1e8360851",
    "src/netmon/actor.rs": "c71f0c6e90686e77462b8f8daa84ba2ea178c3185fc2933f61edacbdc8e37852",
    "src/netmon/android.rs": "0a9982c5509773a110dd7b96149f2885801af5abdc8c9bb32ed51057d4e0f185",
    "src/netmon/bsd.rs": "2b3173c50986b1c51db6739e4796a98f286bb2dda6e8fe8975cc0e9af7d7a415",
    "src/netmon/linux.rs": "9b6ee5c652bf3ce69b8ce57fdedde0111476b76720bb1bed268ee949cb9549c7",
    "src/netmon/noop.rs": "c91e8a2ea8cf8c7810bf5d5b0f17ad2ea3aede5611310939e6cdb3f3f3ada18a",
    "src/netmon/wasm_browser.rs": "69e82f1bf170ed6b73443a94be521f45d3e96da9c3676b314a13ffa0aa46c6f2",
    "src/netmon/windows.rs": "709f34c2545333cd043fd2f31b5255899d4ffd8b43f0e92a4ba9e0c45c2fb88d",
    "src/udp.rs": "4ea765f7171ac0b55041df5c892a112a25bb6874a217b892c7d3a52fd24f22b3",
    "tests/patchbay.rs": "ded3163f08e0a4729c92094f89d14d0a4e8aaf2e7b495e496d2fc952af11d926",
    "tests/smoke.rs": "52df6bfc69fc121f4fbd851601a989b8fca7a32f44d5f2ca3e4ed55066a265b5",
}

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
        notes.append(
            f"test-integrity: net -{net_loss} Rust test attribute(s) "
            f"(removed {len(removed_tests)}, added {len(added_tests)}) "
            f"— reviewer verifies coverage: {locations}"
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
                "with @swinherd sign-off if ignoring tests is intentional"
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_cargo_lock_netwatch_checksum(repo_root: Path) -> Optional[str]:
    """Return Cargo.lock checksum for netwatch 0.20.3 if present (absent under [patch.crates-io])."""
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file() or lock_path.is_symlink():
        return None
    try:
        text = lock_path.read_text(encoding="utf-8")
    except OSError:
        return None

    in_pkg = False
    pkg_name: Optional[str] = None
    pkg_version: Optional[str] = None
    pkg_checksum: Optional[str] = None

    def flush() -> Optional[str]:
        if pkg_name == "netwatch" and pkg_version == NETWATCH_CRATE_VERSION:
            return pkg_checksum
        return None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            found = flush()
            if found is not None:
                return found
            in_pkg = True
            pkg_name = None
            pkg_version = None
            pkg_checksum = None
            continue
        if not in_pkg:
            continue
        if line.startswith("[") and line != "[[package]]":
            found = flush()
            if found is not None:
                return found
            in_pkg = False
            continue
        if line.startswith('name = "') and line.endswith('"'):
            pkg_name = line[len('name = "') : -1]
        elif line.startswith('version = "') and line.endswith('"'):
            pkg_version = line[len('version = "') : -1]
        elif line.startswith('checksum = "') and line.endswith('"'):
            pkg_checksum = line[len('checksum = "') : -1]

    return flush()


def _find_cached_netwatch_crate(cargo_home: Optional[Path] = None) -> Optional[Path]:
    """Locate cached crates.io netwatch-0.20.3.crate under $CARGO_HOME/registry/cache."""
    if cargo_home is None:
        env_home = os.environ.get("CARGO_HOME", "").strip()
        cargo_home = Path(env_home) if env_home else (Path.home() / ".cargo")
    cache_root = cargo_home / "registry" / "cache"
    if not cache_root.is_dir():
        return None
    try:
        candidates = sorted(
            p
            for p in cache_root.rglob(NETWATCH_CRATE_FILENAME)
            if p.is_file() and not p.is_symlink()
        )
    except OSError:
        return None
    return candidates[0] if candidates else None


def _verify_cached_netwatch_crate_delta(
    local_files: Dict[str, bytes],
    crate_path: Path,
    expected_crate_sha256: str,
) -> Tuple[List[str], List[str]]:
    """Verify cached netwatch-0.20.3.crate checksum and exact modified file set vs upstream."""
    errors: List[str] = []
    notes: List[str] = []

    try:
        crate_bytes = crate_path.read_bytes()
    except OSError as exc:
        return [f"[netwatch-patch] failed reading cached {crate_path}: {exc}"], []

    actual_crate_sha256 = _sha256_bytes(crate_bytes)
    if actual_crate_sha256 != expected_crate_sha256:
        return [
            f"[netwatch-patch] cached {crate_path} SHA-256 mismatch: "
            f"got {actual_crate_sha256}, expected {expected_crate_sha256}"
        ], []

    upstream_files: Dict[str, bytes] = {}
    try:
        with tarfile.open(crate_path, "r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if not member.name.startswith(NETWATCH_CRATE_PREFIX):
                    errors.append(
                        f"[netwatch-patch] unexpected archive member {member.name!r} in {crate_path}"
                    )
                    continue
                rel = member.name[len(NETWATCH_CRATE_PREFIX) :]
                if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                    errors.append(
                        f"[netwatch-patch] unsafe archive path {member.name!r} in {crate_path}"
                    )
                    continue
                if rel in NETWATCH_UPSTREAM_METADATA_FILES:
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    errors.append(
                        f"[netwatch-patch] could not extract {member.name!r} from {crate_path}"
                    )
                    continue
                upstream_files[rel] = extracted.read()
    except (OSError, tarfile.TarError) as exc:
        return [f"[netwatch-patch] failed reading tarball {crate_path}: {exc}"], []

    if errors:
        return errors, notes

    local_comparable = {
        rel: data
        for rel, data in local_files.items()
        if rel not in NETWATCH_LOCAL_ONLY_FILES
    }
    missing_from_local = sorted(set(upstream_files) - set(local_comparable))
    extra_in_local = sorted(set(local_comparable) - set(upstream_files))
    modified_files = sorted(
        rel
        for rel in (set(upstream_files) & set(local_comparable))
        if upstream_files[rel] != local_comparable[rel]
    )

    if missing_from_local:
        errors.append(
            "[netwatch-patch] upstream netwatch files deleted from local patch: "
            + ", ".join(missing_from_local)
        )
    if extra_in_local:
        errors.append(
            "[netwatch-patch] undocumented local files added relative to upstream netwatch: "
            + ", ".join(extra_in_local)
        )
    if set(modified_files) != set(NETWATCH_ALLOWED_MODIFIED_FILES):
        errors.append(
            f"[netwatch-patch] files modified vs upstream netwatch {NETWATCH_CRATE_VERSION} "
            f"({modified_files}) do not match PATCH.md allowlist "
            f"({sorted(NETWATCH_ALLOWED_MODIFIED_FILES)})"
        )

    if not errors:
        notes.append(
            f"netwatch-patch: verified upstream {NETWATCH_CRATE_FILENAME} "
            f"(sha256={expected_crate_sha256}) delta strictly matches "
            f"{', '.join(sorted(NETWATCH_ALLOWED_MODIFIED_FILES))}"
        )
    return errors, notes


def check_netwatch_patch_integrity(
    repo_root: Path,
    *,
    cargo_home: Optional[Path] = None,
    manifest: Optional[Dict[str, str]] = None,
    expected_crate_sha256: Optional[str] = None,
) -> Tuple[List[str], List[str]]:
    """Verify crates/patches/netwatch integrity offline + optional cached .crate delta (#5927)."""
    patch_root = repo_root / NETWATCH_PATCH_RELPATH
    cargo_toml = repo_root / "Cargo.toml"
    patch_referenced = False
    if cargo_toml.is_file() and not cargo_toml.is_symlink():
        try:
            patch_referenced = NETWATCH_PATCH_RELPATH in cargo_toml.read_text(encoding="utf-8")
        except OSError:
            patch_referenced = False

    if not patch_root.exists() and not patch_root.is_symlink():
        if patch_referenced:
            return [
                f"[netwatch-patch] Cargo.toml references {NETWATCH_PATCH_RELPATH} "
                "but directory is missing"
            ], []
        return [], []

    if patch_root.is_symlink() or not patch_root.is_dir():
        return [
            f"[netwatch-patch] {NETWATCH_PATCH_RELPATH} must be a real directory (not a symlink)"
        ], []

    pinned_manifest = NETWATCH_PATCH_MANIFEST_SHA256 if manifest is None else manifest
    errors: List[str] = []
    notes: List[str] = []
    local_files: Dict[str, bytes] = {}

    for dirpath, dirnames, filenames in os.walk(patch_root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        base = Path(dirpath)
        for dname in list(dirnames):
            dpath = base / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(patch_root).as_posix()
                errors.append(
                    f"[netwatch-patch] {NETWATCH_PATCH_RELPATH}/{rel}: symlink directory forbidden (fail closed)"
                )
                dirnames.remove(dname)
        for fname in filenames:
            fpath = base / fname
            rel = fpath.relative_to(patch_root).as_posix()
            if fpath.is_symlink():
                errors.append(
                    f"[netwatch-patch] {NETWATCH_PATCH_RELPATH}/{rel}: symlink file forbidden (fail closed)"
                )
                continue
            if not fpath.is_file():
                errors.append(
                    f"[netwatch-patch] {NETWATCH_PATCH_RELPATH}/{rel}: non-regular file forbidden (fail closed)"
                )
                continue
            try:
                local_files[rel] = fpath.read_bytes()
            except OSError as exc:
                errors.append(
                    f"[netwatch-patch] {NETWATCH_PATCH_RELPATH}/{rel}: unreadable ({exc})"
                )

    missing_manifest = sorted(set(pinned_manifest) - set(local_files))
    extra_manifest = sorted(set(local_files) - set(pinned_manifest))
    for rel in missing_manifest:
        errors.append(
            f"[netwatch-patch] missing pinned file {NETWATCH_PATCH_RELPATH}/{rel}"
        )
    for rel in extra_manifest:
        errors.append(
            f"[netwatch-patch] unpinned extra file {NETWATCH_PATCH_RELPATH}/{rel} "
            "(update PATCH.md and pinned SHA-256 manifest after review)"
        )

    for rel in sorted(set(pinned_manifest) & set(local_files)):
        actual_sha = _sha256_bytes(local_files[rel])
        expected_sha = pinned_manifest[rel]
        if actual_sha != expected_sha:
            errors.append(
                f"[netwatch-patch] {NETWATCH_PATCH_RELPATH}/{rel}: SHA-256 mismatch "
                f"(got {actual_sha}, expected {expected_sha}; review delta against upstream "
                f"netwatch {NETWATCH_CRATE_VERSION} and update PATCH.md + manifest if intentional)"
            )

    lock_checksum = _extract_cargo_lock_netwatch_checksum(repo_root)
    crate_sha = expected_crate_sha256 or NETWATCH_UPSTREAM_CRATE_SHA256
    if lock_checksum is not None and lock_checksum != crate_sha:
        errors.append(
            f"[netwatch-patch] Cargo.lock netwatch {NETWATCH_CRATE_VERSION} checksum "
            f"{lock_checksum} != pinned {crate_sha}"
        )

    cached_crate = _find_cached_netwatch_crate(cargo_home=cargo_home)
    if cached_crate is not None:
        crate_errs, crate_notes = _verify_cached_netwatch_crate_delta(
            local_files, cached_crate, crate_sha
        )
        errors.extend(crate_errs)
        notes.extend(crate_notes)
    elif not errors:
        notes.append(
            f"netwatch-patch: verified {len(pinned_manifest)} pinned files offline "
            f"(cached {NETWATCH_CRATE_FILENAME} not present)"
        )

    if not errors and cached_crate is not None:
        notes.insert(
            0,
            f"netwatch-patch: verified {len(pinned_manifest)} pinned files offline",
        )

    return errors, notes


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
    patch_errors, patch_notes = check_netwatch_patch_integrity(repo_root)
    errors = unscannable_errors + errors + patch_errors
    notes = notes + patch_notes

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
