#!/usr/bin/env python3
"""Fail-closed release-gate backstop for working-docs zero-CI merges.

Walks every first-parent commit C in <base-ref>..<sha> (defaulting <base-ref>
to the latest reachable release tag matching --tag-glob before <sha>^1).

For each commit C:
  1. Verify via the GitHub API whether C has verified green required-workflow
     CI of its own:
       - Direct main run (head_sha == C, head_branch == main, event in
         push/workflow_dispatch/schedule, status == completed,
         conclusion == success), OR
       - Unique merged same-repo non-fork PR targeting main with exact git tree
         equality tree(C) == tree(pr.head.sha) and a verified green
         pull_request run of the required workflow on pr.head.sha.
  2. If C has NO verified green CI of its own, fail closed unless ALL working-
     docs bypass invariants hold:
       - Local git diff C^1..C changes 1..100 files, every entry strictly
         matches ^docs/(ideas|planning)/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\\.md$
         with no '.', '..', control chars, or backslashes, and exact regular-
         file mode (A: 000000->100644, M: 100644->100644, D: 100644->000000).
       - If C is a 2-parent merge commit, merge-base(C^1, C^2)..C^2 ALSO
         satisfies the exact same allowlist and mode rules (octopus merges
         with >2 parents are rejected).
       - The pinned bypass config (deploy/working-docs-bypass.json) has a
         valid integer app_id, non-empty app_slug/bot_login, and includes
         --repo in allowed_repos.
       - C matches a unique merged same-repo non-fork PR targeting main (direct
         pushes refused), whose full PR detail has merged_by.type == "Bot",
         merged_by.login == bot_login (and matching bot_user_id if pinned),
         and GET /apps/{app_slug} returns id == app_id.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

WORKING_DOCS_FILE_RE = re.compile(
    r"^docs/(ideas|planning)/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.md$",
    re.ASCII,
)
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
MODE_RE = re.compile(r"^[0-7]{6}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
WORKFLOW_RE = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")
APP_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+$")

EMPTY_TREE_SHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
MAX_BYPASS_FILES = 100
DIRECT_MAIN_EVENTS = frozenset(("push", "workflow_dispatch", "schedule"))
ALLOWED_MODES: dict[str, tuple[str, str]] = {
    "A": ("000000", "100644"),
    "M": ("100644", "100644"),
    "D": ("100644", "000000"),
}


class BackstopError(RuntimeError):
    """Raised on any policy violation, malformed payload, or git/API error."""


def _is_pos_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val > 0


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
        return f"path {path!r} is outside working-docs allowlist (docs/ideas/**/*.md, docs/planning/**/*.md)"
    return None


def parse_and_validate_diff_tree(raw: bytes, label: str) -> list[tuple[str, str]]:
    """Parse NUL-delimited `git diff-tree -r --raw --no-abbrev --no-renames -z` output
    and enforce working-docs allowlist, exact modes, and 1..100 file count.
    """
    if not raw:
        raise BackstopError(f"{label}: empty diff (bypass commits must modify 1..{MAX_BYPASS_FILES} files)")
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
            # Reject explicit rename/copy records even if supplied outside --no-renames.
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
        raise BackstopError(f"{label}: empty diff (bypass commits must modify 1..{MAX_BYPASS_FILES} files)")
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
    """Load and structurally validate deploy/working-docs-bypass.json."""
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BackstopError(f"cannot read bypass config {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise BackstopError(f"invalid JSON in bypass config {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise BackstopError(f"bypass config {path} must be a JSON object")

    version = data.get("version")
    if isinstance(version, bool) or version != 1:
        raise BackstopError(f"bypass config {path}: unsupported version {version!r} (expected 1)")

    app_id = data.get("app_id")
    if app_id is not None and not _is_pos_int(app_id):
        raise BackstopError(f"bypass config {path}: app_id must be a positive integer or null (got {app_id!r})")

    app_slug = data.get("app_slug")
    if not isinstance(app_slug, str) or not APP_SLUG_RE.fullmatch(app_slug):
        raise BackstopError(f"bypass config {path}: invalid app_slug {app_slug!r}")

    bot_login = data.get("bot_login")
    if not isinstance(bot_login, str) or not bot_login or bot_login != f"{app_slug}[bot]":
        raise BackstopError(
            f"bypass config {path}: bot_login {bot_login!r} must match '{app_slug}[bot]'"
        )

    bot_user_id = data.get("bot_user_id")
    if bot_user_id is not None and not _is_pos_int(bot_user_id):
        raise BackstopError(
            f"bypass config {path}: bot_user_id must be a positive integer or null (got {bot_user_id!r})"
        )

    allowed_repos = data.get("allowed_repos")
    if (
        not isinstance(allowed_repos, list)
        or not allowed_repos
        or not all(isinstance(r, str) and REPO_RE.fullmatch(r) for r in allowed_repos)
    ):
        raise BackstopError(f"bypass config {path}: allowed_repos must be a non-empty list of owner/repo strings")

    return {
        "version": 1,
        "app_id": app_id,
        "app_slug": app_slug,
        "bot_login": bot_login,
        "bot_user_id": bot_user_id,
        "allowed_repos": list(allowed_repos),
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
    return proc.stdout.strip() == "true"


def git_merge_bases(repo_dir: Path, p1: str, p2: str) -> list[str]:
    proc = _run_git(repo_dir, ["merge-base", "--all", p1, p2])
    if proc.returncode != 0:
        raise BackstopError(f"git merge-base failed for {p1[:12]} and {p2[:12]}: {proc.stderr.strip()}")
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


def git_resolve_commits(
    repo_dir: Path,
    sha: str,
    tag_glob: str,
    base_ref: str | None,
) -> tuple[str | None, list[str]]:
    """Return (base_sha_or_None, first-parent commits in oldest..newest order ending at sha)."""
    full_sha = git_verify_commit(repo_dir, sha)
    if full_sha != sha:
        raise BackstopError(f"--sha {sha} resolved to different commit {full_sha}")

    base_sha: str | None = None
    if base_ref:
        base_sha = git_verify_commit(repo_dir, base_ref)
        anc = _run_git(repo_dir, ["merge-base", "--is-ancestor", base_sha, full_sha])
        if anc.returncode != 0:
            raise BackstopError(f"--base-ref {base_ref!r} ({base_sha[:12]}) is not an ancestor of {full_sha[:12]}")
        if base_sha == full_sha:
            raise BackstopError(f"--base-ref {base_ref!r} equals --sha {full_sha[:12]}; refusing empty commit range")
        rev_range = f"{base_sha}..{full_sha}"
    else:
        if git_is_shallow(repo_dir):
            raise BackstopError(
                "repository is a shallow clone; fetch full history (fetch-depth: 0) or pass --base-ref"
            )
        parents = git_parents(repo_dir, full_sha)
        if not parents:
            rev_range = full_sha
        else:
            desc = _run_git(
                repo_dir,
                ["describe", "--tags", "--abbrev=0", "--match", tag_glob, f"{full_sha}^1"],
            )
            if desc.returncode == 0:
                tag_name = desc.stdout.strip()
                if not tag_name:
                    raise BackstopError(f"git describe returned empty tag for {full_sha[:12]}^1")
                base_sha = git_verify_commit(repo_dir, tag_name)
                rev_range = f"{base_sha}..{full_sha}"
            else:
                # Confirm genuinely no matching reachable tag exists before walking from root.
                tag_check = _run_git(repo_dir, ["tag", "--merged", f"{full_sha}^1", "--list", tag_glob])
                if tag_check.returncode != 0:
                    raise BackstopError(f"git tag check failed: {tag_check.stderr.strip()}")
                if tag_check.stdout.strip():
                    raise BackstopError(
                        f"git describe failed despite matching tags ({tag_glob}): {desc.stderr.strip()}"
                    )
                rev_range = full_sha

    rev = _run_git(repo_dir, ["rev-list", "--first-parent", "--reverse", rev_range])
    if rev.returncode != 0:
        raise BackstopError(f"git rev-list failed for {rev_range}: {rev.stderr.strip()}")
    commits = [line.strip() for line in rev.stdout.splitlines() if line.strip()]
    if not commits or not all(HEX40_RE.fullmatch(c) for c in commits):
        raise BackstopError(f"git rev-list returned empty or invalid commit list for {rev_range}")
    if commits[-1] != full_sha:
        raise BackstopError(f"commit range {rev_range} does not end at {full_sha}")
    return base_sha, commits


def verify_local_bypass_diff(repo_dir: Path, sha: str) -> int:
    """Enforce strict working-docs diff and mode rules on C^1..C (and merge side branch if merge)."""
    parents = git_parents(repo_dir, sha)
    if len(parents) > 2:
        raise BackstopError(
            f"{sha[:12]}: merge commit has {len(parents)} parents (octopus merges are forbidden for bypass)"
        )
    p1 = parents[0] if parents else EMPTY_TREE_SHA
    raw = git_diff_tree_raw(repo_dir, p1, sha)
    entries = parse_and_validate_diff_tree(raw, f"{sha[:12]} ({p1[:12]}..{sha[:12]})")

    if len(parents) == 2:
        p2 = parents[1]
        bases = git_merge_bases(repo_dir, p1, p2)
        for mb in bases:
            side_raw = git_diff_tree_raw(repo_dir, mb, p2)
            parse_and_validate_diff_tree(side_raw, f"{sha[:12]} side-branch ({mb[:12]}..{p2[:12]})")

    return len(entries)


def _run_sort_key(run: dict[str, Any]) -> tuple[str, int]:
    rid = run.get("id")
    if not _is_pos_int(rid):
        raise BackstopError(f"workflow run missing valid integer id: {run!r}")
    created = run.get("created_at")
    if created is not None and not isinstance(created, str):
        raise BackstopError(f"workflow run {rid} has invalid created_at: {created!r}")
    return (created or "", rid)


def _extract_unique_main_pr(pulls: list[dict[str, Any]], repo: str, sha: str) -> tuple[dict[str, Any] | None, str]:
    """Return (pr_dict, '') if pulls contains a unique valid merged same-repo PR for sha,
    else (None, reason).
    """
    matches = [p for p in pulls if isinstance(p, dict) and p.get("merge_commit_sha") == sha]
    if not matches:
        return None, "no merged PR has merge_commit_sha == commit SHA (direct push?)"
    if len(matches) > 1:
        return None, f"ambiguous: {len(matches)} PRs share merge_commit_sha == commit SHA"
    pr = matches[0]
    pr_num = pr.get("number")
    if not _is_pos_int(pr_num):
        return None, "PR missing valid positive integer number"
    merged_at = pr.get("merged_at")
    if not isinstance(merged_at, str) or not merged_at:
        return None, f"PR #{pr_num} is not merged (merged_at empty/null)"
    if "state" in pr and pr.get("state") != "closed":
        return None, f"PR #{pr_num} is not closed (state={pr.get('state')!r})"
    if pr.get("draft") is True:
        return None, f"PR #{pr_num} is marked draft"
    base = pr.get("base")
    if not isinstance(base, dict) or base.get("ref") != "main":
        base_ref = base.get("ref") if isinstance(base, dict) else None
        return None, f"PR #{pr_num} base ref is {base_ref!r}, expected 'main'"
    base_repo = base.get("repo")
    if not isinstance(base_repo, dict) or base_repo.get("full_name") != repo:
        got_base_repo = base_repo.get("full_name") if isinstance(base_repo, dict) else None
        return None, f"PR #{pr_num} base repo mismatch ({got_base_repo!r} != {repo!r})"
    head = pr.get("head")
    if not isinstance(head, dict):
        return None, f"PR #{pr_num} missing head metadata"
    head_sha = head.get("sha")
    if not isinstance(head_sha, str) or not HEX40_RE.fullmatch(head_sha):
        return None, f"PR #{pr_num} has invalid head.sha {head_sha!r}"
    head_repo = head.get("repo")
    if not isinstance(head_repo, dict):
        return None, f"PR #{pr_num} missing head.repo metadata (deleted/fork repo)"
    if head_repo.get("full_name") != repo:
        return None, f"PR #{pr_num} head repo {head_repo.get('full_name')!r} != {repo!r} (cross-repo/fork rejected)"
    if head_repo.get("fork") is not False:
        return None, f"PR #{pr_num} head repo is a fork (fork={head_repo.get('fork')!r})"
    return pr, ""


def _check_direct_main_ci(
    api: Any,
    repo: str,
    sha: str,
    workflow: str,
    wf_path: str,
) -> tuple[bool, str]:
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
        return False, "no direct main run"
    latest = max(main_runs, key=_run_sort_key)
    rid = latest["id"]
    listed_attempt = latest.get("run_attempt")
    detail = api.get_workflow_run(repo, rid)
    if detail.get("id") != rid:
        return False, f"run {rid} detail id mismatch"
    if not isinstance(detail.get("repository"), dict) or detail["repository"].get("full_name") != repo:
        return False, f"run {rid} repository mismatch"
    if detail.get("path") != wf_path:
        return False, f"run {rid} path mismatch"
    if detail.get("head_sha") != sha or detail.get("head_branch") != "main":
        return False, f"run {rid} head_sha/head_branch mismatch"
    if detail.get("event") not in DIRECT_MAIN_EVENTS:
        return False, f"run {rid} disallowed event {detail.get('event')!r}"
    if listed_attempt is not None and detail.get("run_attempt") != listed_attempt:
        return False, f"run {rid} attempt mismatch (listed={listed_attempt}, live={detail.get('run_attempt')})"
    if detail.get("status") != "completed" or detail.get("conclusion") != "success":
        return False, (
            f"latest direct main run {rid} not green "
            f"(status={detail.get('status')!r}, conclusion={detail.get('conclusion')!r})"
        )
    return True, f"direct-main run {rid} ({detail.get('event')})"


def _check_pr_ci(
    api: Any,
    repo: str,
    sha: str,
    pr: dict[str, Any],
    workflow: str,
    wf_path: str,
) -> tuple[bool, str]:
    pr_num = pr["number"]
    pr_head_sha = pr["head"]["sha"]
    pr_head_ref = pr["head"].get("ref")
    if not isinstance(pr_head_ref, str) or not pr_head_ref:
        return False, f"PR #{pr_num} missing head.ref"
    c_tree = api.get_commit_tree(repo, sha)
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
        if not isinstance(head_repo, dict) or head_repo.get("full_name") != repo or head_repo.get("fork") is not False:
            continue
        prs_field = r.get("pull_requests")
        if prs_field is not None:
            if not isinstance(prs_field, list):
                continue
            if prs_field and not any(isinstance(x, dict) and x.get("number") == pr_num for x in prs_field):
                continue
        pr_runs.append(r)

    if not pr_runs:
        return False, f"no pull_request {workflow} run for PR #{pr_num} head {pr_head_sha[:7]}"

    latest = max(pr_runs, key=_run_sort_key)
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
    if not isinstance(d_head_repo, dict) or d_head_repo.get("full_name") != repo or d_head_repo.get("fork") is not False:
        return False, f"PR #{pr_num} run {rid} head_repository mismatch or fork"
    if listed_attempt is not None and detail.get("run_attempt") != listed_attempt:
        return False, f"PR #{pr_num} run {rid} attempt mismatch"
    if detail.get("status") != "completed" or detail.get("conclusion") != "success":
        return False, (
            f"PR #{pr_num} latest run {rid} not green "
            f"(status={detail.get('status')!r}, conclusion={detail.get('conclusion')!r})"
        )
    return True, f"pr-ci PR #{pr_num} run {rid}"


def _verify_bypass_pr_and_app(
    api: Any,
    repo: str,
    sha: str,
    pr: dict[str, Any] | None,
    pr_err: str,
    config: dict[str, Any],
    app_cache: dict[str, dict[str, Any]],
) -> str:
    if pr is None:
        raise BackstopError(f"{sha[:12]}: working-docs bypass refused: {pr_err}")

    pr_num = pr["number"]
    detail = api.get_pull_detail(repo, pr_num)
    if detail.get("number") != pr_num:
        raise BackstopError(f"{sha[:12]}: PR detail number mismatch ({detail.get('number')!r} != {pr_num})")
    if detail.get("merge_commit_sha") != sha:
        raise BackstopError(
            f"{sha[:12]}: PR #{pr_num} detail merge_commit_sha mismatch ({detail.get('merge_commit_sha')!r})"
        )
    if "merged" in detail and detail.get("merged") is not True:
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail merged={detail.get('merged')!r} != True")
    if not isinstance(detail.get("merged_at"), str) or not detail.get("merged_at"):
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail missing merged_at")
    if detail.get("state") != "closed":
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail state={detail.get('state')!r} != 'closed'")
    if detail.get("draft") is True:
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail marked draft")
    base = detail.get("base")
    if (
        not isinstance(base, dict)
        or base.get("ref") != "main"
        or not isinstance(base.get("repo"), dict)
        or base["repo"].get("full_name") != repo
    ):
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail base repo/ref mismatch")
    head = detail.get("head")
    head_repo = head.get("repo") if isinstance(head, dict) else None
    if (
        not isinstance(head_repo, dict)
        or head_repo.get("full_name") != repo
        or head_repo.get("fork") is not False
    ):
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} detail head repo mismatch or fork")

    merged_by = detail.get("merged_by")
    if not isinstance(merged_by, dict):
        raise BackstopError(f"{sha[:12]}: PR #{pr_num} missing merged_by identity")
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
            f"{sha[:12]}: GET /apps/{app_slug} returned id={got_app_id!r}, expected pinned app_id={config['app_id']!r}"
        )

    return f"PR #{pr_num} merged by {config['bot_login']} (app_id={config['app_id']})"


def verify_range(
    *,
    repo: str,
    sha: str,
    required_workflow: str,
    repo_dir: Path,
    bypass_config_path: Path,
    api: Any,
    tag_glob: str = "v[0-9]*",
    base_ref: str | None = None,
) -> list[dict[str, str]]:
    """Verify every first-parent commit in <base_ref>..<sha> (fail closed).

    Returns a list of per-commit verification records on success, or raises BackstopError.
    """
    if not REPO_RE.fullmatch(repo):
        raise BackstopError(f"invalid --repo {repo!r}")
    if not HEX40_RE.fullmatch(sha):
        raise BackstopError(f"invalid --sha {sha!r} (expected 40 lowercase hex chars)")
    if not WORKFLOW_RE.fullmatch(required_workflow):
        raise BackstopError(f"invalid --required-workflow {required_workflow!r}")

    config = load_bypass_config(bypass_config_path)
    _, commits = git_resolve_commits(repo_dir, sha, tag_glob, base_ref)
    wf_path = f".github/workflows/{required_workflow}"
    app_cache: dict[str, dict[str, Any]] = {}
    results: list[dict[str, str]] = []

    for commit_sha in commits:
        ok_main, main_detail = _check_direct_main_ci(api, repo, commit_sha, required_workflow, wf_path)
        if ok_main:
            results.append({"sha": commit_sha, "mode": "direct-main", "detail": main_detail})
            continue

        pulls = api.get_commit_pulls(repo, commit_sha)
        pr, pr_err = _extract_unique_main_pr(pulls, repo, commit_sha)
        if pr is not None:
            ok_pr, pr_detail = _check_pr_ci(api, repo, commit_sha, pr, required_workflow, wf_path)
            if ok_pr:
                results.append({"sha": commit_sha, "mode": "pr-ci", "detail": pr_detail})
                continue

        # No verified green CI of its own -> must satisfy ALL working-docs bypass checks.
        file_count = verify_local_bypass_diff(repo_dir, commit_sha)
        require_bypass_enabled(config, repo)
        bypass_detail = _verify_bypass_pr_and_app(api, repo, commit_sha, pr, pr_err, config, app_cache)
        results.append(
            {
                "sha": commit_sha,
                "mode": "working-docs-bypass",
                "detail": f"{bypass_detail} ({file_count} file(s))",
            }
        )

    return results


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify release commit range against working-docs zero-CI backstop policy."
    )
    parser.add_argument("--repo", required=True, help="GitHub repository (owner/repo)")
    parser.add_argument("--sha", required=True, help="Full 40-char lowercase hex commit SHA to release")
    parser.add_argument(
        "--required-workflow",
        required=True,
        help="Required CI workflow filename (e.g. e2e.yml)",
    )
    parser.add_argument(
        "--tag-glob",
        default="v[0-9]*",
        help="Release tag glob used with git describe (default: 'v[0-9]*')",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Optional explicit base ref/commit (overrides --tag-glob auto-detection)",
    )
    parser.add_argument(
        "--bypass-config",
        default="deploy/working-docs-bypass.json",
        help="Path to pinned bypass identity config (default: deploy/working-docs-bypass.json)",
    )
    parser.add_argument(
        "--repo-dir",
        default=".",
        help="Path to local git repository checkout (default: .)",
    )
    return parser


def main(argv: list[str]) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_dir = Path(args.repo_dir).resolve()
    cfg_path = Path(args.bypass_config)
    if not cfg_path.is_absolute():
        cfg_path = repo_dir / cfg_path

    api = GhApiClient()
    try:
        results = verify_range(
            repo=args.repo,
            sha=args.sha,
            required_workflow=args.required_workflow,
            repo_dir=repo_dir,
            bypass_config_path=cfg_path,
            api=api,
            tag_glob=args.tag_glob,
            base_ref=args.base_ref,
        )
    except BackstopError as exc:
        print(f"FAIL: working-docs backstop rejected {args.sha}: {exc}", file=sys.stderr)
        return 1

    ci_count = sum(1 for r in results if r["mode"] != "working-docs-bypass")
    bypass_count = sum(1 for r in results if r["mode"] == "working-docs-bypass")
    for r in results:
        print(f"OK {r['sha'][:12]} [{r['mode']}]: {r['detail']}")
    print(
        f"PASS: verified {len(results)} commit(s) up to {args.sha[:12]} "
        f"({ci_count} CI-verified, {bypass_count} working-docs bypass)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
