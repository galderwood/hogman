#!/usr/bin/env python3
"""Fail-closed release-gate backstop for working-docs zero-CI merges.

Pure Python 3 stdlib + local git CLI + `gh api` (100% self-contained and kept
byte-for-byte identical across galderwood/hogman and galderwood/hogman-ops).

CI verification boundary note:
  "Has CI" in this backstop is evaluated at **run-conclusion level** across
  historical commits since the prior published GitHub Release, while
  `deploy/ops-ci-green.sh` and `deploy/core-ci-green.sh` enforce **job-level
  plus freshness** verification for `RELEASE_SHA` itself.

Base release resolution (eliminates git tag & fake release spoofing):
  Unless `--base-ref` is explicitly supplied for testing, this script NEVER
  trusts `git describe --tags`. Instead it fetches ALL pages of
  `GET /repos/{repo}/releases?per_page=100` and filters strictly for published
  GitHub Releases (`draft == false`, valid ISO-8601 `published_at`, `tag_name`
  matching `--tag-glob`, `author.type == "Bot"` and
  `author.login == "github-actions[bot]"`, 40-char lowercase hex
  `target_commitish` that is a valid strict ancestor of `--sha` in local git
  AND matches `git rev-parse refs/tags/<tag_name>^{commit}`). Any non-draft
  release matching `--tag-glob` authored by the configured working-docs bypass
  identity fails closed immediately as tampering. Among qualifying releases,
  the closest strict ancestor on `git rev-list --first-parent <sha>` is chosen.
  Shallow checkouts (`git rev-parse --is-shallow-repository != false`) always
  fail closed.

Per-commit verification (eliminates workflow_dispatch / push whitewashing):
  Walks every first-parent commit C in <base_sha>..<sha>. For each commit C:
    1. FIRST queries `GET /repos/{repo}/commits/{C}/pulls` for merged PR(s)
       with `merge_commit_sha == C` (failing closed on >1 matching PRs).
    2. If a matching merged PR exists, fetches `GET /repos/{repo}/pulls/{n}`
       and inspects `merged_by` BEFORE checking CI:
         - If `merged_by` matches the configured working-docs bypass identity
           (`bot_login` or pinned `bot_user_id`), C MUST ALWAYS pass ALL
           working-docs bypass invariants (bypass enabled with positive int
           `app_id`, `GET /apps/{app_slug}` matches `app_id`, same-repo
           non-fork merged PR targeting `main`, `merged_by.type == "Bot"`,
           pinned `bot_login` + `bot_user_id`, and local `git diff-tree -r
           --raw --no-abbrev --no-renames -z` on `C^1..C` plus merge
           side-branch `merge-base(C^1, C^2)..C^2` touching 1..100 files
           strictly inside `docs/ideas/**/*.md` or `docs/planning/**/*.md`
           with exact `100644` regular-file modes) — EVEN IF a later
           `workflow_dispatch`, `push`, or `pull_request` CI run succeeded on C.
         - If `merged_by` is NOT the bypass identity (normal PR), C MUST have
           verified green `--required-workflow` CI (latest direct main run
           completed/success, or if no direct main run exists, verified same-
           repo non-fork PR-CI reuse with exact git tree equality
           `tree(C) == tree(pr.head.sha)`). Non-bypass commits without green CI
           fail closed and are never excused as a working-docs bypass.
    3. If NO matching merged PR exists (direct push to `main`), C MUST have a
       verified green direct main run of `--required-workflow` (working-docs
       bypass is strictly pull-request-only).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WORKING_DOCS_FILE_RE = re.compile(
    r"^docs/(ideas|planning)/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.md$",
    re.ASCII,
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MODE_RE = re.compile(r"^[0-7]{6}$")
APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,38}$")
BOT_LOGIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,38}\[bot\]$")
ISO_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$"
)

ALLOWED_REPOS: frozenset[str] = frozenset(
    {
        "galderwood/hogman",
        "galderwood/hogman-ops",
    }
)
ALLOWED_REQUIRED_WORKFLOWS: frozenset[str] = frozenset(
    {
        "ci.yml",
        "e2e.yml",
        "security.yml",
    }
)
DIRECT_MAIN_EVENTS: frozenset[str] = frozenset({"push", "workflow_dispatch", "schedule"})
RELEASE_BOT_LOGIN = "github-actions[bot]"
DEFAULT_TAG_GLOB = "v[0-9]*"
DEFAULT_BYPASS_CONFIG = Path(__file__).resolve().parent / "working-docs-bypass.json"

MAX_BYPASS_FILES = 100
ALLOWED_MODES: dict[str, tuple[str, str]] = {
    "A": ("000000", "100644"),
    "M": ("100644", "100644"),
    "D": ("100644", "000000"),
}
_BYPASS_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "app_id",
        "app_slug",
        "bot_login",
        "bot_user_id",
        "allowed_repos",
        "allowed_bot_approvers",
    }
)


class BackstopError(RuntimeError):
    """Raised on any policy violation, tampering detection, malformed payload, or git/API error."""


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


def _parse_iso_utc(raw: Any) -> float | None:
    if not isinstance(raw, str) or not ISO_UTC_RE.fullmatch(raw):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc).timestamp()


def validate_working_doc_path(path: str) -> str | None:
    """Return None if path is a strictly allowed working-doc .md path, else error."""
    if not isinstance(path, str) or not path:
        return "empty file path"
    for bad in ("\r", "\n", "\x00", "\\"):
        if bad in path:
            return f"forbidden character {bad!r} in path {path!r}"
    segments = path.split("/")
    for seg in segments:
        if not seg or seg in (".", ".."):
            return f"forbidden path segment {seg!r} in path {path!r}"
    if WORKING_DOCS_FILE_RE.fullmatch(path) is None:
        return (
            f"path {path!r} is outside working-docs allowlist "
            "(docs/ideas/**/*.md, docs/planning/**/*.md)"
        )
    return None


def parse_and_validate_diff_tree(raw: bytes, label: str) -> list[tuple[str, str]]:
    """Parse NUL-delimited `git diff-tree -r --raw --no-abbrev --no-renames -z` output
    and enforce working-docs allowlist, exact 100644 regular-file modes, and 1..100 file count.
    """
    if not raw:
        raise BackstopError(
            f"{label}: empty diff (bypass commits must modify 1..{MAX_BYPASS_FILES} files)"
        )
    if not raw.endswith(b"\x00"):
        raise BackstopError(f"{label}: malformed git diff-tree output (missing trailing NUL)")

    tokens = raw[:-1].split(b"\x00")
    entries: list[tuple[str, str]] = []
    idx = 0
    n_tok = len(tokens)
    while idx < n_tok:
        try:
            meta = tokens[idx].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise BackstopError(f"{label}: non-UTF-8 diff-tree metadata: {exc}") from exc
        if not meta.startswith(":"):
            raise BackstopError(f"{label}: unexpected diff-tree record header {meta!r}")
        parts = meta[1:].split()
        if len(parts) != 5:
            raise BackstopError(f"{label}: malformed diff-tree header {meta!r}")
        old_mode, new_mode, old_sha, new_sha, status = parts
        if not MODE_RE.fullmatch(old_mode) or not MODE_RE.fullmatch(new_mode):
            raise BackstopError(f"{label}: invalid git mode pair {old_mode}->{new_mode}")
        if not HEX40_RE.fullmatch(old_sha) or not HEX40_RE.fullmatch(new_sha):
            raise BackstopError(f"{label}: invalid git object SHA in diff-tree header {meta!r}")

        if status.startswith(("R", "C")):
            src = tokens[idx + 1].decode("utf-8", errors="replace") if idx + 1 < n_tok else "<missing>"
            dst = tokens[idx + 2].decode("utf-8", errors="replace") if idx + 2 < n_tok else "<missing>"
            raise BackstopError(
                f"{label}: rename/copy status {status!r} ({src!r} -> {dst!r}) is forbidden"
            )

        if idx + 1 >= n_tok:
            raise BackstopError(f"{label}: truncated diff-tree output (missing path after {meta!r})")
        try:
            rel_path = tokens[idx + 1].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise BackstopError(f"{label}: non-UTF-8 file path in diff-tree: {exc}") from exc
        idx += 2

        if status not in ALLOWED_MODES:
            raise BackstopError(
                f"{label}: disallowed git diff status {status!r} for {rel_path!r} "
                f"(modes {old_mode}->{new_mode}; only A/M/D regular files allowed)"
            )
        want_modes = ALLOWED_MODES[status]
        if (old_mode, new_mode) != want_modes:
            raise BackstopError(
                f"{label}: disallowed file mode {old_mode}->{new_mode} for {rel_path!r} "
                f"(status {status} requires {want_modes[0]}->{want_modes[1]})"
            )
        path_err = validate_working_doc_path(rel_path)
        if path_err is not None:
            raise BackstopError(f"{label}: {path_err}")

        entries.append((status, rel_path))

    if not entries:
        raise BackstopError(
            f"{label}: empty diff (bypass commits must modify 1..{MAX_BYPASS_FILES} files)"
        )
    if len(entries) > MAX_BYPASS_FILES:
        raise BackstopError(
            f"{label}: changed {len(entries)} files (exceeds maximum {MAX_BYPASS_FILES} for working-docs bypass)"
        )
    return entries


def parse_json_stream(raw: str, label: str) -> list[Any]:
    """Decode one or more concatenated JSON documents (as emitted by `gh api --paginate`)."""
    if not raw or not raw.strip():
        raise BackstopError(f"{label}: empty JSON response")
    decoder = json.JSONDecoder()
    docs: list[Any] = []
    idx = 0
    length = len(raw)
    while idx < length:
        while idx < length and raw[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            obj, next_idx = decoder.raw_decode(raw, idx)
        except json.JSONDecodeError as exc:
            raise BackstopError(f"{label}: invalid JSON response: {exc}") from exc
        docs.append(obj)
        idx = next_idx
    if not docs:
        raise BackstopError(f"{label}: empty JSON response")
    return docs


def load_bypass_config(path: Path) -> dict[str, Any]:
    """Load and strictly validate deploy/working-docs-bypass.json."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise BackstopError(f"cannot read bypass config {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BackstopError(f"invalid JSON in bypass config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BackstopError(f"bypass config {path} must be a JSON object")

    keys = set(data.keys())
    unknown = sorted(keys - _BYPASS_CONFIG_KEYS)
    missing = sorted(_BYPASS_CONFIG_KEYS - keys)
    if unknown:
        raise BackstopError(f"bypass config {path}: unknown field(s): {', '.join(unknown)}")
    if missing:
        raise BackstopError(f"bypass config {path}: missing required field(s): {', '.join(missing)}")

    version = data["version"]
    if isinstance(version, bool) or version != 1:
        raise BackstopError(f"bypass config {path}: unsupported version {version!r} (expected 1)")

    app_id = data["app_id"]
    if app_id is not None and not _is_pos_int(app_id):
        raise BackstopError(
            f"bypass config {path}: app_id must be a positive integer or null (got {app_id!r})"
        )

    app_slug = data["app_slug"]
    if not isinstance(app_slug, str) or not APP_SLUG_RE.fullmatch(app_slug):
        raise BackstopError(f"bypass config {path}: invalid app_slug {app_slug!r}")

    bot_login = data["bot_login"]
    if not isinstance(bot_login, str) or not bot_login or bot_login != f"{app_slug}[bot]":
        raise BackstopError(
            f"bypass config {path}: bot_login {bot_login!r} must match '{app_slug}[bot]'"
        )

    bot_user_id = data["bot_user_id"]
    if bot_user_id is not None and not _is_pos_int(bot_user_id):
        raise BackstopError(
            f"bypass config {path}: bot_user_id must be a positive integer or null (got {bot_user_id!r})"
        )

    allowed_repos = data["allowed_repos"]
    if not isinstance(allowed_repos, list) or not allowed_repos:
        raise BackstopError(
            f"bypass config {path}: allowed_repos must be a non-empty list of allowed repos"
        )
    seen_repos: set[str] = set()
    for r in allowed_repos:
        if not isinstance(r, str) or r not in ALLOWED_REPOS:
            raise BackstopError(
                f"bypass config {path}: disallowed repo {r!r} in allowed_repos"
            )
        if r in seen_repos:
            raise BackstopError(
                f"bypass config {path}: duplicate repo {r!r} in allowed_repos"
            )
        seen_repos.add(r)

    allowed_bot_approvers = data["allowed_bot_approvers"]
    if not isinstance(allowed_bot_approvers, list) or not allowed_bot_approvers:
        raise BackstopError(
            f"bypass config {path}: allowed_bot_approvers must be a non-empty list"
        )
    seen_bots: set[str] = set()
    for bot in allowed_bot_approvers:
        if not isinstance(bot, str) or not BOT_LOGIN_RE.fullmatch(bot):
            raise BackstopError(
                f"bypass config {path}: invalid bot login {bot!r} in allowed_bot_approvers"
            )
        if bot == bot_login:
            raise BackstopError(
                f"bypass config {path}: bypass bot_login {bot_login!r} must not appear in allowed_bot_approvers"
            )
        if bot in seen_bots:
            raise BackstopError(
                f"bypass config {path}: duplicate bot login {bot!r} in allowed_bot_approvers"
            )
        seen_bots.add(bot)

    return {
        "version": 1,
        "app_id": app_id,
        "app_slug": app_slug,
        "bot_login": bot_login,
        "bot_user_id": bot_user_id,
        "allowed_repos": list(allowed_repos),
        "allowed_bot_approvers": list(allowed_bot_approvers),
    }


def require_bypass_enabled(config: dict[str, Any], repo: str) -> None:
    if config.get("app_id") is None:
        raise BackstopError(
            "working-docs bypass is disabled (app_id is null in bypass config); "
            "all commits must have verified green CI until a dedicated bypass App ID is pinned"
        )
    if repo not in config["allowed_repos"]:
        raise BackstopError(
            f"repository {repo!r} is not allowlisted in bypass config allowed_repos ({config['allowed_repos']!r})"
        )


def _is_bypass_actor(actor: dict[str, Any], config: dict[str, Any]) -> bool:
    """Return True if actor matches the configured bypass bot login or pinned bot_user_id."""
    if actor.get("login") == config["bot_login"]:
        return True
    bot_uid = config.get("bot_user_id")
    if bot_uid is not None and not isinstance(actor.get("id"), bool) and actor.get("id") == bot_uid:
        return True
    return False


class GhApiClient:
    """Minimal GitHub REST API client backed by `gh api` (zero pip dependencies)."""

    def __init__(self, gh_bin: str | None = None) -> None:
        self.gh_bin = gh_bin or os.environ.get("GH_BIN", "gh")

    def _call(self, endpoint: str, *, paginate: bool = False) -> list[Any]:
        cmd = [self.gh_bin, "api"]
        if paginate:
            cmd.append("--paginate")
        cmd.append(endpoint)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        except OSError as exc:
            raise BackstopError(f"failed invoking {self.gh_bin} api {endpoint}: {exc}") from exc
        if proc.returncode != 0:
            err = proc.stderr.strip() or f"exit status {proc.returncode}"
            raise BackstopError(f"GitHub API request failed ({endpoint}): {err}")
        return parse_json_stream(proc.stdout, f"GitHub API {endpoint}")

    def get_releases(self, repo: str) -> list[dict[str, Any]]:
        endpoint = f"repos/{repo}/releases?per_page=100"
        pages = self._call(endpoint, paginate=True)
        releases: list[dict[str, Any]] = []
        for page in pages:
            if not isinstance(page, list):
                raise BackstopError(f"malformed releases payload from {endpoint} (expected JSON list)")
            for row in page:
                if not isinstance(row, dict):
                    raise BackstopError(f"malformed release entry from {endpoint}")
                releases.append(row)
        return releases

    def get_workflow_runs(self, repo: str, workflow: str, head_sha: str) -> list[dict[str, Any]]:
        endpoint = f"repos/{repo}/actions/workflows/{workflow}/runs?head_sha={head_sha}&per_page=100"
        pages = self._call(endpoint, paginate=True)
        runs: list[dict[str, Any]] = []
        for page in pages:
            if not isinstance(page, dict) or not isinstance(page.get("workflow_runs"), list):
                raise BackstopError(f"malformed workflow_runs payload from {endpoint}")
            for row in page["workflow_runs"]:
                if not isinstance(row, dict):
                    raise BackstopError(f"malformed workflow run entry from {endpoint}")
                runs.append(row)
        return runs

    def get_workflow_run(self, repo: str, run_id: int) -> dict[str, Any]:
        endpoint = f"repos/{repo}/actions/runs/{run_id}"
        pages = self._call(endpoint, paginate=False)
        if len(pages) != 1 or not isinstance(pages[0], dict):
            raise BackstopError(f"malformed workflow run detail payload from {endpoint}")
        return pages[0]

    def get_commit_pulls(self, repo: str, sha: str) -> list[dict[str, Any]]:
        endpoint = f"repos/{repo}/commits/{sha}/pulls?per_page=100"
        pages = self._call(endpoint, paginate=True)
        pulls: list[dict[str, Any]] = []
        for page in pages:
            if not isinstance(page, list):
                raise BackstopError(f"malformed pulls payload from {endpoint}")
            for row in page:
                if not isinstance(row, dict):
                    raise BackstopError(f"malformed pull entry from {endpoint}")
                pulls.append(row)
        return pulls

    def get_commit_tree(self, repo: str, sha: str) -> str:
        endpoint = f"repos/{repo}/commits/{sha}"
        pages = self._call(endpoint, paginate=False)
        if len(pages) != 1 or not isinstance(pages[0], dict):
            raise BackstopError(f"malformed commit payload from {endpoint}")
        commit_obj = pages[0].get("commit")
        tree_obj = commit_obj.get("tree") if isinstance(commit_obj, dict) else None
        tree_sha = tree_obj.get("sha") if isinstance(tree_obj, dict) else None
        if not isinstance(tree_sha, str) or not HEX40_RE.fullmatch(tree_sha):
            raise BackstopError(f"commit {sha} API response missing valid commit.tree.sha")
        return tree_sha

    def get_pull_detail(self, repo: str, pr_number: int) -> dict[str, Any]:
        endpoint = f"repos/{repo}/pulls/{pr_number}"
        pages = self._call(endpoint, paginate=False)
        if len(pages) != 1 or not isinstance(pages[0], dict):
            raise BackstopError(f"malformed pull detail payload from {endpoint}")
        return pages[0]

    def get_app(self, app_slug: str) -> dict[str, Any]:
        endpoint = f"apps/{app_slug}"
        pages = self._call(endpoint, paginate=False)
        if len(pages) != 1 or not isinstance(pages[0], dict):
            raise BackstopError(f"malformed app payload from {endpoint}")
        return pages[0]


def _run_git(repo_dir: Path, args: list[str], *, binary: bool = False) -> subprocess.CompletedProcess:
    cmd = ["git", "-C", str(repo_dir), "-c", "diff.renames=false", *args]
    try:
        return subprocess.run(cmd, capture_output=True, text=not binary, check=False)
    except OSError as exc:
        raise BackstopError(f"failed invoking git {' '.join(args)}: {exc}") from exc


def git_verify_commit(repo_dir: Path, ref: str) -> str:
    proc = _run_git(repo_dir, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if proc.returncode != 0:
        raise BackstopError(f"git commit {ref!r} not found in {repo_dir}: {proc.stderr.strip()}")
    sha = proc.stdout.strip()
    if not HEX40_RE.fullmatch(sha):
        raise BackstopError(f"git rev-parse returned invalid SHA {sha!r} for {ref!r}")
    return sha


def git_try_verify_commit(repo_dir: Path, ref: str) -> str | None:
    proc = _run_git(repo_dir, ["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"])
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha if HEX40_RE.fullmatch(sha) else None


def git_tree_sha(repo_dir: Path, ref: str) -> str | None:
    proc = _run_git(repo_dir, ["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"])
    if proc.returncode != 0:
        return None
    tree = proc.stdout.strip()
    return tree if HEX40_RE.fullmatch(tree) else None


def git_is_ancestor(repo_dir: Path, ancestor: str, descendant: str) -> bool:
    proc = _run_git(repo_dir, ["merge-base", "--is-ancestor", ancestor, descendant])
    return proc.returncode == 0


def git_parents(repo_dir: Path, sha: str) -> list[str]:
    proc = _run_git(repo_dir, ["rev-list", "--parents", "-n", "1", sha])
    if proc.returncode != 0:
        raise BackstopError(f"git rev-list --parents failed for {sha}: {proc.stderr.strip()}")
    parts = proc.stdout.strip().split()
    if not parts or parts[0] != sha:
        raise BackstopError(f"unexpected git rev-list --parents output for {sha}: {proc.stdout!r}")
    parents = parts[1:]
    for p in parents:
        if not HEX40_RE.fullmatch(p):
            raise BackstopError(f"invalid parent SHA {p!r} for {sha}")
    return parents


def git_is_shallow(repo_dir: Path) -> bool:
    proc = _run_git(repo_dir, ["rev-parse", "--is-shallow-repository"])
    if proc.returncode != 0:
        raise BackstopError(f"git rev-parse --is-shallow-repository failed: {proc.stderr.strip()}")
    val = proc.stdout.strip()
    if val == "false":
        return False
    if val == "true":
        return True
    raise BackstopError(f"unexpected output from git rev-parse --is-shallow-repository: {val!r}")


def git_merge_bases(repo_dir: Path, p1: str, p2: str) -> list[str]:
    proc = _run_git(repo_dir, ["merge-base", "--all", p1, p2])
    if proc.returncode != 0:
        raise BackstopError(
            f"git merge-base failed for {p1[:12]} and {p2[:12]}: {proc.stderr.strip()}"
        )
    bases = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not bases or not all(HEX40_RE.fullmatch(b) for b in bases):
        raise BackstopError(f"no valid merge-base between {p1[:12]} and {p2[:12]}")
    return bases


def git_diff_tree_raw(repo_dir: Path, base_treeish: str, head_treeish: str) -> bytes:
    proc = _run_git(
        repo_dir,
        ["diff-tree", "-r", "--raw", "--no-abbrev", "--no-renames", "-z", base_treeish, head_treeish],
        binary=True,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise BackstopError(f"git diff-tree {base_treeish[:12]}..{head_treeish[:12]} failed: {err}")
    return proc.stdout


def resolve_base_and_commits(
    *,
    api: Any,
    repo: str,
    repo_dir: Path,
    sha: str,
    tag_glob: str,
    config: dict[str, Any],
    base_ref: str | None = None,
    allow_no_base_release: bool = False,
) -> tuple[str, str | None, list[str]]:
    """Resolve base boundary (published GitHub Release or explicit --base-ref)
    and return (base_label, base_sha_or_None, first_parent_commits_oldest_to_newest).
    """
    full_sha = git_verify_commit(repo_dir, sha)
    if full_sha != sha:
        raise BackstopError(f"--sha {sha} resolved to different commit {full_sha}")

    if git_is_shallow(repo_dir):
        raise BackstopError(
            "repository is a shallow clone; fetch full history (fetch-depth: 0) before running backstop"
        )

    base_label: str
    base_sha: str | None
    if base_ref:
        base_sha = git_verify_commit(repo_dir, base_ref)
        if not git_is_ancestor(repo_dir, base_sha, full_sha):
            raise BackstopError(
                f"--base-ref {base_ref!r} ({base_sha[:12]}) is not an ancestor of {full_sha[:12]}"
            )
        if base_sha == full_sha:
            raise BackstopError(
                f"--base-ref {base_ref!r} equals --sha {full_sha[:12]}; refusing empty commit range"
            )
        base_label = base_ref
        rev_range = f"{base_sha}..{full_sha}"
    else:
        releases = api.get_releases(repo)
        if not isinstance(releases, list):
            raise BackstopError("GitHub releases API did not return a JSON list")

        qualifying: dict[str, list[str]] = {}
        for rel in releases:
            if not isinstance(rel, dict):
                raise BackstopError("malformed release entry in GitHub releases API response")
            tag_name = rel.get("tag_name")
            if not isinstance(tag_name, str) or not tag_name:
                continue
            if not fnmatch.fnmatchcase(tag_name, tag_glob):
                continue
            if rel.get("draft") is not False:
                continue

            author = rel.get("author")
            if isinstance(author, dict) and _is_bypass_actor(author, config):
                raise BackstopError(
                    f"tampering detected: published release {tag_name!r} matching {tag_glob!r} "
                    f"was authored by bypass identity {author.get('login')!r} (id={author.get('id')!r})"
                )
            if (
                not isinstance(author, dict)
                or author.get("type") != "Bot"
                or author.get("login") != RELEASE_BOT_LOGIN
            ):
                continue

            if _parse_iso_utc(rel.get("published_at")) is None:
                continue

            target_sha = rel.get("target_commitish")
            if not isinstance(target_sha, str) or not HEX40_RE.fullmatch(target_sha):
                continue

            if git_try_verify_commit(repo_dir, target_sha) != target_sha:
                continue
            if target_sha == full_sha or not git_is_ancestor(repo_dir, target_sha, full_sha):
                continue

            if any(ch in tag_name for ch in ("\x00", "\r", "\n", "\\")) or ".." in tag_name:
                raise BackstopError(f"published release has unsafe tag_name {tag_name!r}")
            local_tag_sha = git_try_verify_commit(repo_dir, f"refs/tags/{tag_name}")
            if local_tag_sha != target_sha:
                raise BackstopError(
                    f"published release {tag_name!r} tag mismatch: local refs/tags/{tag_name} "
                    f"resolves to {local_tag_sha!r}, expected release target_commitish {target_sha}"
                )

            qualifying.setdefault(target_sha, []).append(tag_name)

        fp_proc = _run_git(repo_dir, ["rev-list", "--first-parent", full_sha])
        if fp_proc.returncode != 0:
            raise BackstopError(
                f"git rev-list --first-parent failed for {full_sha}: {fp_proc.stderr.strip()}"
            )
        first_parents = [line.strip() for line in fp_proc.stdout.splitlines() if line.strip()]
        if (
            not first_parents
            or first_parents[0] != full_sha
            or not all(HEX40_RE.fullmatch(c) for c in first_parents)
        ):
            raise BackstopError(f"unexpected git rev-list --first-parent output for {full_sha}")

        base_sha = None
        base_label = "<root>"
        for anc in first_parents[1:]:
            if anc in qualifying:
                base_sha = anc
                base_label = sorted(qualifying[anc])[-1]
                break

        if base_sha is None:
            if not allow_no_base_release:
                raise BackstopError(
                    f"no qualifying published GitHub Release matching {tag_glob!r} "
                    f"(authored by {RELEASE_BOT_LOGIN}) found on first-parent history before "
                    f"{full_sha[:12]} (pass --base-ref or --allow-no-base-release explicitly)"
                )
            rev_range = full_sha
        else:
            rev_range = f"{base_sha}..{full_sha}"

    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", rev_range])
    if rev.returncode != 0:
        raise BackstopError(f"git rev-list failed for {rev_range}: {rev.stderr.strip()}")
    commits = [line.strip() for line in rev.stdout.splitlines() if line.strip()]
    if not commits or not all(HEX40_RE.fullmatch(c) for c in commits):
        raise BackstopError(f"git rev-list returned empty or invalid commit list for {rev_range}")
    if commits[-1] != full_sha:
        raise BackstopError(f"commit range {rev_range} does not end at {full_sha}")
    return base_label, base_sha, commits


def verify_local_bypass_diff(repo_dir: Path, sha: str) -> int:
    """Enforce strict working-docs diff and 100644 mode rules on C^1..C
    (and every merge-base(C^1, C^2)..C^2 on 2-parent merge commits).
    """
    parents = git_parents(repo_dir, sha)
    if len(parents) == 0:
        raise BackstopError(f"{sha[:12]}: root commit (0 parents) cannot use working-docs bypass")
    if len(parents) > 2:
        raise BackstopError(
            f"{sha[:12]}: merge commit has {len(parents)} parents (octopus merges are forbidden for bypass)"
        )
    p1 = parents[0]
    raw = git_diff_tree_raw(repo_dir, p1, sha)
    entries = parse_and_validate_diff_tree(raw, f"{sha[:12]} ({p1[:12]}..{sha[:12]})")

    if len(parents) == 2:
        p2 = parents[1]
        bases = git_merge_bases(repo_dir, p1, p2)
        for mb in bases:
            side_raw = git_diff_tree_raw(repo_dir, mb, p2)
            parse_and_validate_diff_tree(
                side_raw, f"{sha[:12]} side-branch ({mb[:12]}..{p2[:12]})"
            )

    return len(entries)


def _select_latest_run(runs: list[dict[str, Any]], label: str) -> dict[str, Any]:
    keyed: list[tuple[float, int, dict[str, Any]]] = []
    for r in runs:
        rid = r.get("id")
        ts = _parse_iso_utc(r.get("created_at"))
        if not _is_pos_int(rid) or ts is None:
            raise BackstopError(f"{label}: workflow run missing valid created_at or id ({r!r})")
        keyed.append((ts, rid, r))
    keyed.sort(key=lambda item: (item[0], item[1]))
    return keyed[-1][2]


def _validate_same_repo_main_pr(
    pr: dict[str, Any],
    repo: str,
    sha: str,
    *,
    label: str,
    require_merged_flag: bool = False,
) -> tuple[bool, str]:
    pr_num = pr.get("number")
    if not _is_pos_int(pr_num):
        return False, f"{label}: PR missing valid positive integer number"
    if pr.get("merge_commit_sha") != sha:
        return (
            False,
            f"{label}: PR #{pr_num} merge_commit_sha mismatch ({pr.get('merge_commit_sha')!r} != {sha})",
        )
    if require_merged_flag and "merged" in pr and pr.get("merged") is not True:
        return False, f"{label}: PR #{pr_num} merged={pr.get('merged')!r} != True"
    merged_at = pr.get("merged_at")
    if not isinstance(merged_at, str) or not merged_at:
        return False, f"{label}: PR #{pr_num} is not merged (merged_at empty/null)"
    if pr.get("state") != "closed":
        return False, f"{label}: PR #{pr_num} is not closed (state={pr.get('state')!r})"
    if pr.get("draft") is not False:
        return False, f"{label}: PR #{pr_num} is draft or missing draft=false"

    base = pr.get("base")
    if not isinstance(base, dict) or base.get("ref") != "main":
        base_ref = base.get("ref") if isinstance(base, dict) else None
        return False, f"{label}: PR #{pr_num} base ref is {base_ref!r}, expected 'main'"
    base_repo = base.get("repo")
    if not isinstance(base_repo, dict) or base_repo.get("full_name") != repo:
        got_base_repo = base_repo.get("full_name") if isinstance(base_repo, dict) else None
        return False, f"{label}: PR #{pr_num} base repo mismatch ({got_base_repo!r} != {repo!r})"

    head = pr.get("head")
    if not isinstance(head, dict):
        return False, f"{label}: PR #{pr_num} missing head metadata"
    head_sha = head.get("sha")
    if not isinstance(head_sha, str) or not HEX40_RE.fullmatch(head_sha):
        return False, f"{label}: PR #{pr_num} has invalid head.sha {head_sha!r}"
    head_repo = head.get("repo")
    if not isinstance(head_repo, dict):
        return False, f"{label}: PR #{pr_num} missing head.repo metadata (deleted/fork repo)"
    if head_repo.get("full_name") != repo:
        return (
            False,
            f"{label}: PR #{pr_num} head repo {head_repo.get('full_name')!r} != {repo!r} (cross-repo/fork rejected)",
        )
    if head_repo.get("fork") is not False:
        return False, f"{label}: PR #{pr_num} head repo is a fork (fork={head_repo.get('fork')!r})"
    return True, ""


def _check_direct_main_ci(
    api: Any,
    repo: str,
    sha: str,
    workflow: str,
    wf_path: str,
) -> tuple[str, str]:
    """Check run-conclusion-level direct main CI on sha.

    Returns ("pass", detail), ("fail", reason) when a direct main run exists
    and is not green (blocking fallback to PR-CI reuse), or ("none", reason)
    when no qualifying direct main run exists.
    """
    runs = api.get_workflow_runs(repo, workflow, sha)
    main_runs = [
        r
        for r in runs
        if isinstance(r.get("repository"), dict)
        and r["repository"].get("full_name") == repo
        and r.get("path") == wf_path
        and r.get("head_sha") == sha
        and r.get("head_branch") == "main"
        and r.get("event") in DIRECT_MAIN_EVENTS
    ]
    if not main_runs:
        return "none", "no direct main run"
    latest = _select_latest_run(main_runs, f"{sha[:12]} direct main runs")
    rid = latest["id"]
    listed_attempt = latest.get("run_attempt")
    detail = api.get_workflow_run(repo, rid)
    if detail.get("id") != rid:
        return "fail", f"run {rid} detail id mismatch"
    if not isinstance(detail.get("repository"), dict) or detail["repository"].get("full_name") != repo:
        return "fail", f"run {rid} repository mismatch"
    if detail.get("path") != wf_path:
        return "fail", f"run {rid} path mismatch"
    if detail.get("head_sha") != sha or detail.get("head_branch") != "main":
        return "fail", f"run {rid} head_sha/head_branch mismatch"
    if detail.get("event") not in DIRECT_MAIN_EVENTS:
        return "fail", f"run {rid} disallowed event {detail.get('event')!r}"
    if listed_attempt is not None and detail.get("run_attempt") != listed_attempt:
        return (
            "fail",
            f"run {rid} attempt mismatch (listed={listed_attempt}, live={detail.get('run_attempt')})",
        )
    if detail.get("status") != "completed" or detail.get("conclusion") != "success":
        return (
            "fail",
            f"latest direct main run {rid} not green "
            f"(status={detail.get('status')!r}, conclusion={detail.get('conclusion')!r})",
        )
    return "pass", f"direct-main run {rid} ({detail.get('event')})"


def _check_pr_ci(
    api: Any,
    repo_dir: Path,
    repo: str,
    sha: str,
    pr: dict[str, Any],
    workflow: str,
    wf_path: str,
) -> tuple[bool, str]:
    """Check run-conclusion-level PR-CI reuse with exact git tree equality."""
    pr_num = pr["number"]
    pr_head_sha = pr["head"]["sha"]
    pr_head_ref = pr["head"].get("ref")
    if not isinstance(pr_head_ref, str) or not pr_head_ref:
        return False, f"PR #{pr_num} missing head.ref"

    c_tree = git_tree_sha(repo_dir, sha)
    if c_tree is None:
        raise BackstopError(f"{sha[:12]}: unable to resolve local git tree")
    h_tree = git_tree_sha(repo_dir, pr_head_sha)
    if h_tree is None:
        h_tree = api.get_commit_tree(repo, pr_head_sha)
    if c_tree != h_tree:
        return False, f"PR #{pr_num} tree mismatch ({c_tree[:12]} != {h_tree[:12]})"

    runs = api.get_workflow_runs(repo, workflow, pr_head_sha)
    pr_runs: list[dict[str, Any]] = []
    for r in runs:
        if not (
            isinstance(r.get("repository"), dict)
            and r["repository"].get("full_name") == repo
            and r.get("path") == wf_path
            and r.get("head_sha") == pr_head_sha
            and r.get("head_branch") == pr_head_ref
            and r.get("event") == "pull_request"
        ):
            continue
        head_repo = r.get("head_repository")
        if (
            not isinstance(head_repo, dict)
            or head_repo.get("full_name") != repo
            or head_repo.get("fork") is not False
        ):
            continue
        prs_field = r.get("pull_requests")
        if prs_field is not None:
            if not isinstance(prs_field, list):
                continue
            if prs_field and not any(
                isinstance(x, dict) and x.get("number") == pr_num for x in prs_field
            ):
                continue
        pr_runs.append(r)

    if not pr_runs:
        return False, f"no pull_request {workflow} run for PR #{pr_num} head {pr_head_sha[:7]}"

    latest = _select_latest_run(pr_runs, f"{sha[:12]} PR #{pr_num} runs")
    rid = latest["id"]
    listed_attempt = latest.get("run_attempt")
    detail = api.get_workflow_run(repo, rid)
    if detail.get("id") != rid:
        return False, f"PR #{pr_num} run {rid} detail id mismatch"
    if not isinstance(detail.get("repository"), dict) or detail["repository"].get("full_name") != repo:
        return False, f"PR #{pr_num} run {rid} repository mismatch"
    if detail.get("path") != wf_path:
        return False, f"PR #{pr_num} run {rid} path mismatch"
    if (
        detail.get("head_sha") != pr_head_sha
        or detail.get("head_branch") != pr_head_ref
        or detail.get("event") != "pull_request"
    ):
        return False, f"PR #{pr_num} run {rid} head_sha/head_branch/event mismatch"
    d_head_repo = detail.get("head_repository")
    if (
        not isinstance(d_head_repo, dict)
        or d_head_repo.get("full_name") != repo
        or d_head_repo.get("fork") is not False
    ):
        return False, f"PR #{pr_num} run {rid} head_repository mismatch or fork"
    if listed_attempt is not None and detail.get("run_attempt") != listed_attempt:
        return False, f"PR #{pr_num} run {rid} attempt mismatch"
    if detail.get("status") != "completed" or detail.get("conclusion") != "success":
        return (
            False,
            f"PR #{pr_num} latest run {rid} not green "
            f"(status={detail.get('status')!r}, conclusion={detail.get('conclusion')!r})",
        )
    return True, f"pr-ci PR #{pr_num} run {rid}"


def _verify_bypass_identity_and_app(
    api: Any,
    sha: str,
    pr_num: int,
    merged_by: dict[str, Any],
    config: dict[str, Any],
    app_cache: dict[str, dict[str, Any]],
) -> str:
    if merged_by.get("type") != "Bot":
        raise BackstopError(
            f"{sha[:12]}: PR #{pr_num} merged_by.type is {merged_by.get('type')!r}, expected 'Bot'"
        )
    if merged_by.get("login") != config["bot_login"]:
        raise BackstopError(
            f"{sha[:12]}: PR #{pr_num} merged_by.login is {merged_by.get('login')!r}, "
            f"expected pinned {config['bot_login']!r}"
        )
    want_bot_uid = config.get("bot_user_id")
    if want_bot_uid is not None:
        got_uid = merged_by.get("id")
        if not _is_pos_int(got_uid) or got_uid != want_bot_uid:
            raise BackstopError(
                f"{sha[:12]}: PR #{pr_num} merged_by.id is {got_uid!r}, expected pinned {want_bot_uid!r}"
            )

    app_slug = config["app_slug"]
    if app_slug not in app_cache:
        app_cache[app_slug] = api.get_app(app_slug)
    app_info = app_cache[app_slug]
    if "slug" in app_info and app_info.get("slug") != app_slug:
        raise BackstopError(
            f"{sha[:12]}: GET /apps/{app_slug} returned unexpected slug {app_info.get('slug')!r}"
        )
    got_app_id = app_info.get("id")
    if not _is_pos_int(got_app_id) or got_app_id != config["app_id"]:
        raise BackstopError(
            f"{sha[:12]}: GET /apps/{app_slug} returned id={got_app_id!r}, "
            f"expected pinned app_id={config['app_id']!r}"
        )

    return f"PR #{pr_num} merged by {config['bot_login']} (app_id={config['app_id']})"


def verify_backstop(
    *,
    repo: str,
    sha: str,
    required_workflow: str,
    repo_dir: Path,
    bypass_config_path: Path,
    api: Any,
    tag_glob: str = DEFAULT_TAG_GLOB,
    base_ref: str | None = None,
    allow_no_base_release: bool = False,
) -> dict[str, Any]:
    """Verify every first-parent commit in <base_sha>..<sha> (fail closed).

    Evaluates historical commits at run-conclusion level (while ops-ci-green.sh
    and core-ci-green.sh enforce job-level + freshness verification on
    RELEASE_SHA itself), and inspects merged_by FIRST so bypass-merged commits
    can never be whitewashed by a later workflow_dispatch / push CI run.
    """
    if repo not in ALLOWED_REPOS:
        raise BackstopError(f"repository {repo!r} is not in ALLOWED_REPOS")
    if not isinstance(sha, str) or not HEX40_RE.fullmatch(sha):
        raise BackstopError(f"invalid --sha {sha!r} (expected 40 lowercase hex chars)")
    if required_workflow not in ALLOWED_REQUIRED_WORKFLOWS:
        raise BackstopError(
            f"--required-workflow {required_workflow!r} not allowed "
            f"(allowed: {sorted(ALLOWED_REQUIRED_WORKFLOWS)})"
        )

    config = load_bypass_config(bypass_config_path)
    base_label, base_sha, commits = resolve_base_and_commits(
        api=api,
        repo=repo,
        repo_dir=repo_dir,
        sha=sha,
        tag_glob=tag_glob,
        config=config,
        base_ref=base_ref,
        allow_no_base_release=allow_no_base_release,
    )

    wf_path = f".github/workflows/{required_workflow}"
    app_cache: dict[str, dict[str, Any]] = {}
    results: list[dict[str, str]] = []

    for commit_sha in commits:
        # 1. FIRST inspect merged PR(s) for commit_sha.
        pulls = api.get_commit_pulls(repo, commit_sha)
        matches = [
            p for p in pulls if isinstance(p, dict) and p.get("merge_commit_sha") == commit_sha
        ]
        if len(matches) > 1:
            raise BackstopError(
                f"{commit_sha[:12]}: ambiguous: {len(matches)} PRs share merge_commit_sha == {commit_sha}"
            )

        # 2. Direct push (0 merged PRs): MUST have verified green direct main CI; NEVER bypass-eligible.
        if len(matches) == 0:
            main_state, main_detail = _check_direct_main_ci(
                api, repo, commit_sha, required_workflow, wf_path
            )
            if main_state == "pass":
                results.append({"sha": commit_sha, "mode": "direct-main", "detail": main_detail})
                continue
            raise BackstopError(
                f"{commit_sha[:12]}: direct push without merged PR has no verified green "
                f"{required_workflow} direct-main CI ({main_detail}); working-docs bypass is pull-request-only"
            )

        # 3. Unique matching PR: fetch full detail and inspect merged_by FIRST.
        pr = matches[0]
        pr_num = pr.get("number")
        if not _is_pos_int(pr_num):
            raise BackstopError(f"{commit_sha[:12]}: matching PR missing valid positive integer number")

        pr_detail = api.get_pull_detail(repo, pr_num)
        if pr_detail.get("number") != pr_num:
            raise BackstopError(
                f"{commit_sha[:12]}: PR detail number mismatch ({pr_detail.get('number')!r} != {pr_num})"
            )
        if pr_detail.get("merge_commit_sha") != commit_sha:
            raise BackstopError(
                f"{commit_sha[:12]}: PR #{pr_num} detail merge_commit_sha mismatch "
                f"({pr_detail.get('merge_commit_sha')!r})"
            )

        merged_by = pr_detail.get("merged_by")
        if isinstance(merged_by, dict) and _is_bypass_actor(merged_by, config):
            # Bypass-merged commit MUST ALWAYS satisfy ALL working-docs bypass invariants,
            # even if a workflow_dispatch / push / pull_request CI run later succeeded on it.
            ok_pr_list, err_pr_list = _validate_same_repo_main_pr(
                pr, repo, commit_sha, label=f"{commit_sha[:12]} PR list"
            )
            if not ok_pr_list:
                raise BackstopError(err_pr_list)
            ok_pr_det, err_pr_det = _validate_same_repo_main_pr(
                pr_detail,
                repo,
                commit_sha,
                label=f"{commit_sha[:12]} PR #{pr_num} detail",
                require_merged_flag=True,
            )
            if not ok_pr_det:
                raise BackstopError(err_pr_det)
            require_bypass_enabled(config, repo)
            bypass_detail = _verify_bypass_identity_and_app(
                api, commit_sha, pr_num, merged_by, config, app_cache
            )
            file_count = verify_local_bypass_diff(repo_dir, commit_sha)
            results.append(
                {
                    "sha": commit_sha,
                    "mode": "working-docs-bypass",
                    "detail": f"{bypass_detail} ({file_count} file(s))",
                }
            )
            continue

        # 4. Non-bypass PR: MUST have verified green CI (never excused as working-docs bypass).
        main_state, main_detail = _check_direct_main_ci(
            api, repo, commit_sha, required_workflow, wf_path
        )
        if main_state == "pass":
            results.append({"sha": commit_sha, "mode": "direct-main", "detail": main_detail})
            continue
        if main_state == "fail":
            raise BackstopError(
                f"{commit_sha[:12]}: PR #{pr_num} {main_detail}; refusing fallback to PR-CI reuse"
            )

        ok_pr_list, err_pr_list = _validate_same_repo_main_pr(
            pr, repo, commit_sha, label=f"{commit_sha[:12]} PR list"
        )
        if not ok_pr_list:
            raise BackstopError(
                f"{commit_sha[:12]}: PR #{pr_num} has no direct main CI and failed PR-CI eligibility: {err_pr_list}"
            )
        ok_pr_det, err_pr_det = _validate_same_repo_main_pr(
            pr_detail,
            repo,
            commit_sha,
            label=f"{commit_sha[:12]} PR #{pr_num} detail",
            require_merged_flag=True,
        )
        if not ok_pr_det:
            raise BackstopError(
                f"{commit_sha[:12]}: PR #{pr_num} has no direct main CI and failed PR detail validation: {err_pr_det}"
            )

        ok_pr_ci, pr_ci_detail = _check_pr_ci(
            api, repo_dir, repo, commit_sha, pr, required_workflow, wf_path
        )
        if ok_pr_ci:
            results.append({"sha": commit_sha, "mode": "pr-ci", "detail": pr_ci_detail})
            continue

        actor_login = merged_by.get("login") if isinstance(merged_by, dict) else None
        raise BackstopError(
            f"{commit_sha[:12]}: PR #{pr_num} (non-bypass merged_by={actor_login!r}) has no verified "
            f"green {required_workflow} CI ({pr_ci_detail})"
        )

    ci_count = sum(1 for r in results if r["mode"] != "working-docs-bypass")
    bypass_count = sum(1 for r in results if r["mode"] == "working-docs-bypass")
    return {
        "ok": True,
        "repo": repo,
        "sha": sha,
        "required_workflow": required_workflow,
        "base": base_label,
        "base_sha": base_sha,
        "total_commits": len(results),
        "ci_verified": ci_count,
        "bypass_verified": bypass_count,
        "commits": results,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify release commit range against working-docs zero-CI backstop policy."
    )
    parser.add_argument("--repo", required=True, help="GitHub repository (owner/repo)")
    parser.add_argument(
        "--sha", required=True, help="Full 40-char lowercase hex commit SHA to release"
    )
    parser.add_argument(
        "--required-workflow",
        required=True,
        choices=sorted(ALLOWED_REQUIRED_WORKFLOWS),
        help="Required CI workflow filename (e.g. ci.yml or e2e.yml)",
    )
    parser.add_argument(
        "--tag-glob",
        default=DEFAULT_TAG_GLOB,
        help=f"Published GitHub Release tag glob for base resolution (default: {DEFAULT_TAG_GLOB!r})",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional explicit base git ref/commit (overrides published Release auto-detection)",
    )
    parser.add_argument(
        "--allow-no-base-release",
        action="store_true",
        help="Allow verifying from root commit when no prior qualifying GitHub Release exists",
    )
    parser.add_argument(
        "--bypass-config",
        default=str(DEFAULT_BYPASS_CONFIG),
        help=f"Path to pinned bypass identity config (default: {DEFAULT_BYPASS_CONFIG})",
    )
    parser.add_argument(
        "--repo-dir",
        default=".",
        help="Path to local git repository checkout (default: .)",
    )
    return parser


def main(argv: list[str] | None = None, *, api: Any | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_dir = Path(args.repo_dir).resolve()
    cfg_path = Path(args.bypass_config)
    active_api = api if api is not None else GhApiClient()

    try:
        res = verify_backstop(
            repo=args.repo,
            sha=args.sha,
            required_workflow=args.required_workflow,
            repo_dir=repo_dir,
            bypass_config_path=cfg_path,
            api=active_api,
            tag_glob=args.tag_glob,
            base_ref=args.base_ref,
            allow_no_base_release=args.allow_no_base_release,
        )
    except BackstopError as exc:
        print(f"FAIL: working-docs backstop rejected {args.sha}: {exc}", file=sys.stderr)
        return 1

    for r in res["commits"]:
        print(f"OK {r['sha'][:12]} [{r['mode']}]: {r['detail']}")
    print(
        f"PASS: verified {res['total_commits']} commit(s) in {res['base']}..{res['sha'][:12]} "
        f"({res['ci_verified']} CI-verified, {res['bypass_verified']} working-docs-bypass)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
