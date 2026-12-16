#!/usr/bin/env python3
"""Unit and adversarial tests for deploy/verify-working-docs-backstop.py
and the working-docs zero-CI policy rules in deploy/check-workflows.py.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent
BACKSTOP_SCRIPT = DEPLOY_DIR / "verify-working-docs-backstop.py"
CHECK_WORKFLOWS_SCRIPT = DEPLOY_DIR / "check-workflows.py"
BYPASS_CONFIG_PATH = DEPLOY_DIR / "working-docs-bypass.json"

# Canonical SHA-256 of standalone deploy/verify-working-docs-backstop.py
# (kept byte-for-byte identical between galderwood/hogman and galderwood/hogman-ops).
CANONICAL_BACKSTOP_SHA256 = (
    "4974de8086ce3774a878b22b33b144deb39333d16733ffea046ee63461414ed1"
)

REPO = "galderwood/hogman"
WORKFLOW = "e2e.yml"
WF_PATH = f".github/workflows/{WORKFLOW}"
PINNED_APP_ID = 987654
PINNED_BOT_UID = 12345678
PINNED_SLUG = "hogman-docs-merge"
PINNED_BOT_LOGIN = "hogman-docs-merge[bot]"
DEFAULT_BOT_APPROVERS = [
    "hogman-hogman[bot]",
    "hogman-swinherd[bot]",
    "ops-farmer[bot]",
]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


backstop = _load_module("verify_working_docs_backstop", BACKSTOP_SCRIPT)
check_wf = _load_module("check_workflows", CHECK_WORKFLOWS_SCRIPT)


class MockGitHubApi:
    """In-memory mock matching verify-working-docs-backstop.py's API interface."""

    def __init__(self) -> None:
        self.releases: list[dict[str, Any]] = []
        self.workflow_runs: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        self.run_details: dict[int, dict[str, Any]] = {}
        self.commit_pulls: dict[str, list[dict[str, Any]]] = {}
        self.commit_trees: dict[str, str] = {}
        self.pull_details: dict[int, dict[str, Any]] = {}
        self.apps: dict[str, dict[str, Any]] = {
            PINNED_SLUG: {"id": PINNED_APP_ID, "slug": PINNED_SLUG},
        }
        self.fail_on: str | None = None

    def _maybe_fail(self, method: str) -> None:
        if self.fail_on == method or self.fail_on == "*":
            raise backstop.BackstopError(f"simulated GitHub API error in {method}")

    def add_release(
        self,
        tag_name: str,
        target_sha: str,
        *,
        draft: bool = False,
        prerelease: bool = False,
        published_at: str | None = "2026-12-01T10:00:00Z",
        author_login: str = "github-actions[bot]",
        author_type: str = "Bot",
        author_id: int = 41898282,
    ) -> None:
        self.releases.append(
            {
                "tag_name": tag_name,
                "draft": draft,
                "prerelease": prerelease,
                "published_at": published_at,
                "target_commitish": target_sha,
                "author": {
                    "login": author_login,
                    "type": author_type,
                    "id": author_id,
                },
            }
        )

    def add_direct_main_run(
        self,
        sha: str,
        *,
        run_id: int,
        event: str = "workflow_dispatch",
        status: str = "completed",
        conclusion: str = "success",
        created_at: str = "2026-12-16T10:00:00Z",
    ) -> None:
        row = {
            "id": run_id,
            "run_attempt": 1,
            "path": WF_PATH,
            "event": event,
            "head_branch": "main",
            "head_sha": sha,
            "status": status,
            "conclusion": conclusion,
            "created_at": created_at,
            "repository": {"full_name": REPO},
        }
        self.workflow_runs.setdefault((REPO, WORKFLOW, sha), []).append(row)
        self.run_details[run_id] = dict(row)

    def add_pr_ci(
        self,
        merge_sha: str,
        *,
        pr_number: int,
        head_sha: str,
        head_tree_sha: str,
        run_id: int,
        status: str = "completed",
        conclusion: str = "success",
        merged_by_login: str = "maintainer",
        merged_by_type: str = "User",
        merged_by_id: int = 1001,
    ) -> None:
        pr = {
            "number": pr_number,
            "state": "closed",
            "draft": False,
            "merged": True,
            "merged_at": "2026-12-16T09:00:00Z",
            "merge_commit_sha": merge_sha,
            "base": {"ref": "main", "repo": {"full_name": REPO}},
            "head": {
                "sha": head_sha,
                "ref": f"feat/pr-{pr_number}",
                "repo": {"full_name": REPO, "fork": False},
            },
        }
        self.commit_pulls[merge_sha] = [pr]
        detail = dict(pr)
        detail["merged_by"] = {
            "login": merged_by_login,
            "type": merged_by_type,
            "id": merged_by_id,
        }
        self.pull_details[pr_number] = detail
        self.commit_trees[head_sha] = head_tree_sha
        run = {
            "id": run_id,
            "run_attempt": 1,
            "path": WF_PATH,
            "event": "pull_request",
            "head_branch": f"feat/pr-{pr_number}",
            "head_sha": head_sha,
            "status": status,
            "conclusion": conclusion,
            "created_at": "2026-12-16T08:55:00Z",
            "repository": {"full_name": REPO},
            "head_repository": {"full_name": REPO, "fork": False},
            "pull_requests": [{"number": pr_number}],
        }
        self.workflow_runs.setdefault((REPO, WORKFLOW, head_sha), []).append(run)
        self.run_details[run_id] = dict(run)

    def add_bypass_pr(
        self,
        merge_sha: str,
        *,
        pr_number: int,
        head_sha: str | None = None,
        merged_by_login: str = PINNED_BOT_LOGIN,
        merged_by_type: str = "Bot",
        merged_by_id: int = PINNED_BOT_UID,
        head_repo: dict[str, Any] | None = None,
        base_ref: str = "main",
    ) -> None:
        h_sha = head_sha or ("c" * 40)
        h_repo = head_repo if head_repo is not None else {"full_name": REPO, "fork": False}
        pr = {
            "number": pr_number,
            "state": "closed",
            "draft": False,
            "merged": True,
            "merged_at": "2026-12-16T11:00:00Z",
            "merge_commit_sha": merge_sha,
            "base": {"ref": base_ref, "repo": {"full_name": REPO}},
            "head": {"sha": h_sha, "ref": f"docs/pr-{pr_number}", "repo": h_repo},
        }
        self.commit_pulls[merge_sha] = [pr]
        detail = dict(pr)
        detail["merged_by"] = {
            "login": merged_by_login,
            "type": merged_by_type,
            "id": merged_by_id,
        }
        self.pull_details[pr_number] = detail

    def get_releases(self, repo: str) -> list[dict[str, Any]]:
        self._maybe_fail("get_releases")
        return list(self.releases)

    def get_workflow_runs(self, repo: str, workflow: str, head_sha: str) -> list[dict[str, Any]]:
        self._maybe_fail("get_workflow_runs")
        return list(self.workflow_runs.get((repo, workflow, head_sha), []))

    def get_workflow_run(self, repo: str, run_id: int) -> dict[str, Any]:
        self._maybe_fail("get_workflow_run")
        if run_id not in self.run_details:
            raise backstop.BackstopError(f"run {run_id} not found")
        return dict(self.run_details[run_id])

    def get_commit_pulls(self, repo: str, sha: str) -> list[dict[str, Any]]:
        self._maybe_fail("get_commit_pulls")
        return list(self.commit_pulls.get(sha, []))

    def get_commit_tree(self, repo: str, sha: str) -> str:
        self._maybe_fail("get_commit_tree")
        if sha not in self.commit_trees:
            raise backstop.BackstopError(f"commit tree for {sha} not found")
        return self.commit_trees[sha]

    def get_pull_detail(self, repo: str, pr_number: int) -> dict[str, Any]:
        self._maybe_fail("get_pull_detail")
        if pr_number not in self.pull_details:
            raise backstop.BackstopError(f"pull #{pr_number} not found")
        return dict(self.pull_details[pr_number])

    def get_app(self, app_slug: str) -> dict[str, Any]:
        self._maybe_fail("get_app")
        if app_slug not in self.apps:
            raise backstop.BackstopError(f"app {app_slug} not found")
        return dict(self.apps[app_slug])


class TempGitRepo:
    """Helper to build real temporary local git repositories for backstop tests."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Alice Example")
        self.git("config", "user.email", "alice@example.org")
        self.git("config", "commit.gpgsign", "false")
        self.write_file("README.md", "# Example Repo\n")
        self.base_sha = self.commit_all("initial commit")
        self.base_tag = "v2026.12.01-0000001"
        self.git("tag", self.base_tag, self.base_sha)

    def git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"git {args} failed: {proc.stderr}\n{proc.stdout}")
        return proc.stdout.strip()

    def write_file(self, rel: str, content: str, *, mode: int = 0o644) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        os.chmod(p, mode)
        return p

    def commit_all(self, msg: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def tree(self, ref: str = "HEAD") -> str:
        return self.git("rev-parse", f"{ref}^{{tree}}")

    def write_bypass_config(
        self,
        *,
        app_id: int | None = PINNED_APP_ID,
        app_slug: str = PINNED_SLUG,
        bot_login: str = PINNED_BOT_LOGIN,
        bot_user_id: int | None = PINNED_BOT_UID,
        allowed_repos: list[str] | None = None,
        allowed_bot_approvers: list[str] | None = None,
        filename: str = "working-docs-bypass.json",
    ) -> Path:
        cfg = {
            "version": 1,
            "app_id": app_id,
            "app_slug": app_slug,
            "bot_login": bot_login,
            "bot_user_id": bot_user_id,
            "allowed_repos": (
                allowed_repos if allowed_repos is not None else [REPO, "galderwood/hogman-ops"]
            ),
            "allowed_bot_approvers": (
                allowed_bot_approvers
                if allowed_bot_approvers is not None
                else list(DEFAULT_BOT_APPROVERS)
            ),
        }
        path = self.root.parent / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        return path


class WorkingDocsBackstopTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hogman-backstop-test-")
        self.tmp = Path(self._tmp.name)
        self.repo = TempGitRepo(self.tmp / "repo")
        self.api = MockGitHubApi()
        self.api.add_release(self.repo.base_tag, self.repo.base_sha)
        self.cfg_path = self.repo.write_bypass_config()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _verify(
        self,
        sha: str,
        *,
        cfg: Path | None = None,
        base_ref: str | None = None,
        allow_no_base_release: bool = False,
        repo_dir: Path | None = None,
    ) -> dict[str, Any]:
        return backstop.verify_backstop(
            repo=REPO,
            sha=sha,
            required_workflow=WORKFLOW,
            repo_dir=repo_dir or self.repo.root,
            bypass_config_path=cfg or self.cfg_path,
            api=self.api,
            tag_glob="v[0-9]*",
            base_ref=base_ref,
            allow_no_base_release=allow_no_base_release,
        )

    def test_canonical_backstop_sha256_parity(self) -> None:
        actual = hashlib.sha256(BACKSTOP_SCRIPT.read_bytes()).hexdigest()
        self.assertEqual(
            actual,
            CANONICAL_BACKSTOP_SHA256,
            "deploy/verify-working-docs-backstop.py diverged from CANONICAL_BACKSTOP_SHA256; "
            "sync byte-for-byte with galderwood/hogman-ops and update CANONICAL_BACKSTOP_SHA256 in both repos",
        )

    def test_checked_in_bypass_config_valid_and_disabled_by_default(self) -> None:
        cfg = backstop.load_bypass_config(BYPASS_CONFIG_PATH)
        self.assertEqual(cfg["version"], 1)
        self.assertIsNone(cfg["app_id"])
        self.assertEqual(cfg["app_slug"], "hogman-docs-merge")
        self.assertEqual(cfg["bot_login"], "hogman-docs-merge[bot]")
        self.assertIsNone(cfg["bot_user_id"])
        self.assertEqual(cfg["allowed_repos"], ["galderwood/hogman", "galderwood/hogman-ops"])
        self.assertEqual(cfg["allowed_bot_approvers"], DEFAULT_BOT_APPROVERS)

        # Bypass config schema rejects bypass bot in allowed_bot_approvers or invalid bot logins.
        bad_self_approver = self.repo.write_bypass_config(
            allowed_bot_approvers=[PINNED_BOT_LOGIN], filename="bad-self.json"
        )
        with self.assertRaisesRegex(backstop.BackstopError, "must not appear in allowed_bot_approvers"):
            backstop.load_bypass_config(bad_self_approver)

        bad_bot_name = self.repo.write_bypass_config(
            allowed_bot_approvers=["not-a-bot"], filename="bad-bot.json"
        )
        with self.assertRaisesRegex(backstop.BackstopError, "invalid bot login"):
            backstop.load_bypass_config(bad_bot_name)

    def test_all_ci_commits_pass_even_with_null_app_id(self) -> None:
        null_cfg = self.repo.write_bypass_config(app_id=None, bot_user_id=None)
        self.repo.write_file("core/app.go", "package main\n")
        c1 = self.repo.commit_all("code commit 1")
        self.api.add_direct_main_run(c1, run_id=101, event="workflow_dispatch")

        self.repo.write_file("core/app.go", "package main\n// v2\n")
        c2 = self.repo.commit_all("code commit 2")
        self.api.add_pr_ci(
            c2, pr_number=202, head_sha="a" * 40, head_tree_sha=self.repo.tree(c2), run_id=102
        )

        res = self._verify(c2, cfg=null_cfg)
        self.assertEqual([r["mode"] for r in res["commits"]], ["direct-main", "pr-ci"])

    def test_valid_bypass_commits_and_mixed_ci_range_pass(self) -> None:
        # Commit 1: code commit with PR CI
        self.repo.write_file("core/app.go", "package main\n")
        c1 = self.repo.commit_all("code change")
        self.api.add_pr_ci(
            c1, pr_number=10, head_sha="a" * 40, head_tree_sha=self.repo.tree(c1), run_id=201
        )

        # Commit 2: valid working-docs add in ideas + planning nested subdir
        self.repo.write_file("docs/ideas/sketch.md", "# Sketch\n")
        self.repo.write_file("docs/planning/2026/q4-roadmap.md", "# Roadmap\n")
        c2 = self.repo.commit_all("add working docs")
        self.api.add_bypass_pr(c2, pr_number=11)

        # Commit 3: modify and delete working docs (100644)
        self.repo.write_file("docs/ideas/sketch.md", "# Sketch updated\n")
        (self.repo.root / "docs/planning/2026/q4-roadmap.md").unlink()
        c3 = self.repo.commit_all("update and prune working docs")
        self.api.add_bypass_pr(c3, pr_number=12)

        # Commit 4: 2-parent merge commit with strictly working-docs side branch
        self.repo.git("checkout", "-b", "docs-side")
        self.repo.write_file("docs/planning/merge-note.md", "# Merge note\n")
        self.repo.commit_all("side branch working doc")
        self.repo.git("checkout", "main")
        self.repo.git("merge", "--no-ff", "docs-side", "-m", "merge docs PR")
        c4 = self.repo.git("rev-parse", "HEAD")
        self.api.add_bypass_pr(c4, pr_number=13)

        res = self._verify(c4)
        self.assertEqual(
            [r["mode"] for r in res["commits"]],
            ["pr-ci", "working-docs-bypass", "working-docs-bypass", "working-docs-bypass"],
        )

    def test_exact_100_files_bypass_passes(self) -> None:
        for i in range(100):
            self.repo.write_file(f"docs/ideas/doc-{i:03d}.md", f"# Doc {i}\n")
        sha = self.repo.commit_all("add exactly 100 working docs")
        self.api.add_bypass_pr(sha, pr_number=14)
        res = self._verify(sha)
        self.assertEqual(res["commits"][0]["mode"], "working-docs-bypass")

    def test_reject_tag_and_release_spoofing(self) -> None:
        # Bypass actor merges malicious code commit c1, followed by clean CI commit c2.
        self.repo.write_file("core/backdoor.go", "package evil\n")
        c1 = self.repo.commit_all("malicious bypass code commit")
        self.api.add_bypass_pr(c1, pr_number=101)

        self.repo.write_file("core/good.go", "package good\n")
        c2 = self.repo.commit_all("later clean ci commit")
        self.api.add_direct_main_run(c2, run_id=501)

        # 1. Spoofed git tag pointing at c1 with NO GitHub Release -> ignored, walks from real release, REJECTS c1!
        self.repo.git("tag", "v9999.01.01-deadbee", c1)
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(c2)

        # 2. Spoofed DRAFT GitHub Release pointing at c1 -> ignored, walks from real release, REJECTS c1!
        self.api.add_release(
            "v9999.01.01-deadbee",
            c1,
            draft=True,
            author_login="github-actions[bot]",
            author_type="Bot",
        )
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(c2)

        # 3. Spoofed published GitHub Release authored by bypass App -> fails closed immediately as tampering!
        self.api.add_release(
            "v9999.01.02-deadbee",
            c1,
            draft=False,
            author_login=PINNED_BOT_LOGIN,
            author_type="Bot",
            author_id=PINNED_BOT_UID,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "tampering detected.*bypass identity"):
            self._verify(c2)

    def test_reject_mutated_local_tag_for_published_release(self) -> None:
        self.repo.write_file("core/good.go", "package good\n")
        c1 = self.repo.commit_all("good commit")
        self.api.add_direct_main_run(c1, run_id=502)

        # Attacker mutates existing github-actions[bot] release tag locally to point elsewhere.
        self.repo.git("tag", "-f", self.repo.base_tag, c1)
        with self.assertRaisesRegex(backstop.BackstopError, "tag mismatch"):
            self._verify(c1)

    def test_closest_first_parent_release_ignores_republished_older_timestamp(self) -> None:
        # Commit 1: released as v2026.12.02 (older published_at than re-published v2026.12.01!)
        self.repo.write_file("core/old_unverified.go", "package old\n")
        c1 = self.repo.commit_all("released commit")
        self.repo.git("tag", "v2026.12.02-1111111", c1)

        # Commit 2: clean CI commit after v2026.12.02
        self.repo.write_file("core/new.go", "package new\n")
        c2 = self.repo.commit_all("new commit")
        self.api.add_direct_main_run(c2, run_id=503)

        # Re-publish base_tag with a NEWER timestamp than v2026.12.02; closest ancestor c1 MUST still win!
        self.api.releases = [
            {
                "tag_name": self.repo.base_tag,
                "draft": False,
                "published_at": "2026-12-20T00:00:00Z",
                "target_commitish": self.repo.base_sha,
                "author": {"login": "github-actions[bot]", "type": "Bot", "id": 41898282},
            },
            {
                "tag_name": "v2026.12.02-1111111",
                "draft": False,
                "published_at": "2026-12-02T00:00:00Z",
                "target_commitish": c1,
                "author": {"login": "github-actions[bot]", "type": "Bot", "id": 41898282},
            },
        ]
        res = self._verify(c2)
        self.assertEqual(res["base"], "v2026.12.02-1111111")
        self.assertEqual(res["base_sha"], c1)
        self.assertEqual(res["total_commits"], 1)

    def test_reject_dispatch_whitewashing_of_bypass_code_commit(self) -> None:
        # Bypass actor merges a code file PR, AND a green workflow_dispatch run later succeeds on it!
        self.repo.write_file("core/join/main.go", "package main\n")
        sha = self.repo.commit_all("bypass merged code")
        self.api.add_bypass_pr(sha, pr_number=99)
        self.api.add_direct_main_run(sha, run_id=999, event="workflow_dispatch")

        # Backstop checks merged_by FIRST and MUST reject regardless of green workflow_dispatch run!
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(sha)

        # Also rejected if bypass is disabled (app_id is null), even on valid working doc with green dispatch!
        null_cfg = self.repo.write_bypass_config(app_id=None, bot_user_id=None, filename="null.json")
        self.repo.write_file("docs/ideas/note.md", "# Note\n")
        doc_sha = self.repo.commit_all("bypass doc while disabled")
        self.api.add_bypass_pr(doc_sha, pr_number=100)
        self.api.add_direct_main_run(doc_sha, run_id=1000, event="workflow_dispatch")
        with self.assertRaisesRegex(backstop.BackstopError, "app_id is null"):
            self._verify(doc_sha, cfg=null_cfg, base_ref=sha)

    def test_reject_shallow_clone(self) -> None:
        self.repo.write_file("core/app.go", "package main\n")
        c1 = self.repo.commit_all("commit 1")
        self.repo.write_file("core/app.go", "package main\n// v2\n")
        c2 = self.repo.commit_all("commit 2")
        self.api.add_direct_main_run(c1, run_id=601)
        self.api.add_direct_main_run(c2, run_id=602)

        shallow_dir = self.tmp / "shallow"
        subprocess.run(
            ["git", "clone", "--depth=1", f"file://{self.repo.root}", str(shallow_dir)],
            check=True,
            capture_output=True,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "shallow clone"):
            self._verify(c2, repo_dir=shallow_dir)

    def test_missing_base_release_fails_closed_unless_allowed(self) -> None:
        self.api.releases = []
        self.repo.write_file("core/app.go", "package main\n")
        c1 = self.repo.commit_all("c1")
        self.api.add_direct_main_run(self.repo.base_sha, run_id=1)
        self.api.add_direct_main_run(c1, run_id=2)

        with self.assertRaisesRegex(backstop.BackstopError, "no qualifying published GitHub Release"):
            self._verify(c1)

        res = self._verify(c1, allow_no_base_release=True)
        self.assertEqual(res["total_commits"], 2)
        self.assertEqual(res["ci_verified"], 2)

    def test_reject_code_file_without_ci(self) -> None:
        self.repo.write_file("core/join/main.go", "package main\n")
        sha = self.repo.commit_all("untested code")
        self.api.add_bypass_pr(sha, pr_number=20)
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(sha)

    def test_reject_pr_ci_tree_mismatch_on_code_commit(self) -> None:
        self.repo.write_file("core/join/main.go", "package main\n")
        sha = self.repo.commit_all("code with mismatched tree")
        self.api.add_pr_ci(
            sha,
            pr_number=22,
            head_sha="a" * 40,
            head_tree_sha="2" * 40,
            run_id=222,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "tree mismatch"):
            self._verify(sha)

    def test_reject_octopus_merge_on_bypass(self) -> None:
        self.repo.git("checkout", "-b", "side-a")
        self.repo.write_file("docs/ideas/a.md", "# A\n")
        self.repo.commit_all("side a")
        self.repo.git("checkout", "main")
        self.repo.git("checkout", "-b", "side-b")
        self.repo.write_file("docs/ideas/b.md", "# B\n")
        self.repo.commit_all("side b")
        self.repo.git("checkout", "main")
        self.repo.git("merge", "--no-ff", "side-a", "side-b", "-m", "octopus merge")
        oct_sha = self.repo.git("rev-parse", "HEAD")
        self.api.add_bypass_pr(oct_sha, pr_number=51)
        with self.assertRaisesRegex(backstop.BackstopError, "octopus merges"):
            self._verify(oct_sha)

    def test_reject_non_md_in_docs_ideas(self) -> None:
        self.repo.write_file("docs/ideas/run.sh", "#!/bin/sh\necho hi\n")
        sha = self.repo.commit_all("shell script in ideas")
        self.api.add_bypass_pr(sha, pr_number=21)
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(sha)

    def test_reject_uppercase_md_or_other_docs_dir(self) -> None:
        for bad_path in ("docs/ideas/NOTE.MD", "docs/sealed-server.md", "docs/notes/foo.md"):
            err = backstop.validate_working_doc_path(bad_path)
            self.assertIsNotNone(err, f"expected {bad_path!r} to be rejected")

    def test_reject_path_traversal_and_control_chars(self) -> None:
        bad_paths = [
            "",
            "docs/ideas/../README.md",
            "docs/ideas/./note.md",
            "docs/planning/a/../b.md",
            "docs/ideas/foo\nbar.md",
            "docs/ideas/foo\rbar.md",
            "docs/ideas/foo\x00bar.md",
            "docs/ideas/foo\\bar.md",
            "docs/ideas//double.md",
            "docs/ideas/space name.md",
        ]
        for p in bad_paths:
            self.assertIsNotNone(
                backstop.validate_working_doc_path(p), f"expected {p!r} to be rejected"
            )

    def test_reject_rename_out_of_allowlist(self) -> None:
        self.repo.write_file("docs/ideas/note.md", "# Note\n")
        c1 = self.repo.commit_all("add note")
        self.api.add_bypass_pr(c1, pr_number=30)
        self.repo.git("mv", "docs/ideas/note.md", "README-moved.md")
        c2 = self.repo.commit_all("rename out of allowlist")
        self.api.add_bypass_pr(c2, pr_number=31)
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(c2)

    def test_reject_rename_into_allowlist(self) -> None:
        self.repo.write_file("notes.md", "# Root note\n")
        c1 = self.repo.commit_all("add root note")
        self.api.add_direct_main_run(c1, run_id=300)
        (self.repo.root / "docs/ideas").mkdir(parents=True, exist_ok=True)
        self.repo.git("mv", "notes.md", "docs/ideas/notes.md")
        c2 = self.repo.commit_all("rename into allowlist")
        self.api.add_bypass_pr(c2, pr_number=32)
        with self.assertRaisesRegex(backstop.BackstopError, "outside working-docs allowlist"):
            self._verify(c2)

    def test_reject_explicit_rename_status_in_diff_tree_parser(self) -> None:
        raw = (
            f":100644 100644 {'a'*40} {'a'*40} R100\x00docs/ideas/a.md\x00docs/ideas/b.md\x00"
        ).encode("utf-8")
        with self.assertRaisesRegex(backstop.BackstopError, "rename/copy status"):
            backstop.parse_and_validate_diff_tree(raw, "unit")

    def test_reject_symlink_120000_and_type_change(self) -> None:
        target_link = self.repo.root / "docs/ideas/link.md"
        target_link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink("../../README.md", target_link)
        sha = self.repo.commit_all("add symlink in ideas")
        self.api.add_bypass_pr(sha, pr_number=40)
        with self.assertRaisesRegex(backstop.BackstopError, "disallowed file mode 000000->120000"):
            self._verify(sha)

        raw_t = f":100644 120000 {'a'*40} {'b'*40} T\x00docs/ideas/file.md\x00".encode("utf-8")
        with self.assertRaisesRegex(backstop.BackstopError, "disallowed git diff status 'T'"):
            backstop.parse_and_validate_diff_tree(raw_t, "unit")

    def test_reject_executable_100755(self) -> None:
        self.repo.write_file("docs/ideas/exec.md", "# Exec\n", mode=0o755)
        sha = self.repo.commit_all("add executable markdown")
        self.api.add_bypass_pr(sha, pr_number=41)
        with self.assertRaisesRegex(backstop.BackstopError, "disallowed file mode 000000->100755"):
            self._verify(sha)

    def test_reject_chmod_100644_to_100755(self) -> None:
        self.repo.write_file("docs/ideas/plain.md", "# Plain\n", mode=0o644)
        c1 = self.repo.commit_all("add regular doc")
        self.api.add_bypass_pr(c1, pr_number=42)
        os.chmod(self.repo.root / "docs/ideas/plain.md", 0o755)
        c2 = self.repo.commit_all("chmod doc executable")
        self.api.add_bypass_pr(c2, pr_number=43)
        with self.assertRaisesRegex(backstop.BackstopError, "disallowed file mode 100644->100755"):
            self._verify(c2)

    def test_reject_submodule_160000(self) -> None:
        self.repo.git(
            "update-index",
            "--add",
            "--cacheinfo",
            f"160000,{self.repo.base_sha},docs/ideas/sub.md",
        )
        self.repo.git("commit", "-m", "add gitlink submodule entry")
        sha = self.repo.git("rev-parse", "HEAD")
        self.api.add_bypass_pr(sha, pr_number=44)
        with self.assertRaisesRegex(backstop.BackstopError, "disallowed file mode 000000->160000"):
            self._verify(sha)

    def test_reject_more_than_100_files(self) -> None:
        for i in range(101):
            self.repo.write_file(f"docs/planning/doc-{i:03d}.md", f"# Doc {i}\n")
        sha = self.repo.commit_all("add 101 working docs")
        self.api.add_bypass_pr(sha, pr_number=45)
        with self.assertRaisesRegex(backstop.BackstopError, "exceeds maximum 100"):
            self._verify(sha)

    def test_reject_empty_commit(self) -> None:
        self.repo.git("commit", "--allow-empty", "-m", "empty bypass attempt")
        sha = self.repo.git("rev-parse", "HEAD")
        self.api.add_bypass_pr(sha, pr_number=46)
        with self.assertRaisesRegex(backstop.BackstopError, "empty diff"):
            self._verify(sha)

    def test_reject_hidden_non_doc_commit_on_merge_side_branch(self) -> None:
        self.repo.git("checkout", "-b", "evil-side")
        self.repo.write_file("core/evil.go", "package evil\n")
        self.repo.write_file("docs/ideas/ok.md", "# Looks harmless\n")
        self.repo.commit_all("side branch with hidden code")

        self.repo.git("checkout", "main")
        self.repo.git("merge", "--no-ff", "--no-commit", "evil-side")
        self.repo.git("rm", "-f", "core/evil.go")
        self.repo.git("commit", "-m", "evil merge dropping core/evil.go")
        merge_sha = self.repo.git("rev-parse", "HEAD")
        self.api.add_bypass_pr(merge_sha, pr_number=50)

        with self.assertRaisesRegex(backstop.BackstopError, "side-branch.*outside working-docs allowlist"):
            self._verify(merge_sha)

    def test_reject_direct_push_without_pr(self) -> None:
        self.repo.write_file("docs/ideas/direct.md", "# Direct push\n")
        sha = self.repo.commit_all("direct push working doc")
        with self.assertRaisesRegex(backstop.BackstopError, "direct push without merged PR"):
            self._verify(sha)

    def test_reject_wrong_app_id(self) -> None:
        self.repo.write_file("docs/ideas/wrong-app.md", "# Wrong app\n")
        sha = self.repo.commit_all("bypass with wrong app id")
        self.api.add_bypass_pr(sha, pr_number=60)
        self.api.apps[PINNED_SLUG] = {"id": 999999999, "slug": PINNED_SLUG}
        with self.assertRaisesRegex(backstop.BackstopError, "expected pinned app_id"):
            self._verify(sha)

    def test_reject_wrong_bot_login_or_human_merger_or_bot_uid(self) -> None:
        self.repo.write_file("docs/ideas/bot-check.md", "# Bot check\n")
        sha = self.repo.commit_all("bypass identity check")

        # Human merger without CI -> non-bypass PR cannot excuse itself as working-docs bypass
        self.api.add_bypass_pr(
            sha,
            pr_number=61,
            head_sha=sha,
            merged_by_login="alice",
            merged_by_type="User",
            merged_by_id=99,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "non-bypass"):
            self._verify(sha)

        # Wrong bot login without CI -> non-bypass PR rejected
        self.api.add_bypass_pr(
            sha,
            pr_number=61,
            head_sha=sha,
            merged_by_login="other-bot[bot]",
            merged_by_type="Bot",
            merged_by_id=99,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "non-bypass"):
            self._verify(sha)

        # Matching bot login with wrong user type -> bypass check rejects merged_by.type
        self.api.add_bypass_pr(
            sha,
            pr_number=61,
            merged_by_login=PINNED_BOT_LOGIN,
            merged_by_type="User",
            merged_by_id=PINNED_BOT_UID,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "merged_by.type"):
            self._verify(sha)

        # Matching bot login with wrong bot_user_id -> bypass check rejects merged_by.id
        self.api.add_bypass_pr(
            sha,
            pr_number=61,
            merged_by_login=PINNED_BOT_LOGIN,
            merged_by_type="Bot",
            merged_by_id=5555,
        )
        with self.assertRaisesRegex(backstop.BackstopError, "merged_by.id"):
            self._verify(sha)

    def test_reject_null_app_id_when_bypass_needed(self) -> None:
        null_cfg = self.repo.write_bypass_config(app_id=None, bot_user_id=None)
        self.repo.write_file("docs/ideas/null-app.md", "# Null app id\n")
        sha = self.repo.commit_all("working doc while bypass disabled")
        self.api.add_bypass_pr(sha, pr_number=62)
        with self.assertRaisesRegex(backstop.BackstopError, "app_id is null"):
            self._verify(sha, cfg=null_cfg)

    def test_reject_disallowed_repo_in_bypass_config(self) -> None:
        other_cfg = self.repo.write_bypass_config(allowed_repos=["galderwood/hogman-ops"])
        self.repo.write_file("docs/ideas/repo-check.md", "# Repo check\n")
        sha = self.repo.commit_all("working doc wrong repo")
        self.api.add_bypass_pr(sha, pr_number=63)
        with self.assertRaisesRegex(backstop.BackstopError, "not allowlisted in bypass config"):
            self._verify(sha, cfg=other_cfg)

    def test_reject_api_errors_fail_closed(self) -> None:
        self.repo.write_file("docs/ideas/api-err.md", "# API err\n")
        sha = self.repo.commit_all("working doc api err")
        self.api.add_bypass_pr(sha, pr_number=70)
        for method in ("get_releases", "get_commit_pulls", "get_pull_detail", "get_app"):
            self.api.fail_on = method
            with self.assertRaisesRegex(backstop.BackstopError, "simulated GitHub API error"):
                self._verify(sha)

    def test_cli_end_to_end_pass_and_api_failure(self) -> None:
        self.repo.write_file("docs/planning/cli-ok.md", "# CLI OK\n")
        sha = self.repo.commit_all("cli working doc")

        mock_bin = self.tmp / "mock-bin"
        mock_bin.mkdir()
        mock_gh = mock_bin / "gh"
        mock_gh.write_text(
            f"""#!/usr/bin/env python3
import json, os, sys
MODE = os.environ.get("MOCK_GH_MODE", "ok")
if MODE == "error":
    sys.stderr.write("HTTP 502 Bad Gateway\\n")
    sys.exit(1)
args = sys.argv[1:]
ep = args[2] if args[1] == "--paginate" else args[1]
path = ep.split("?", 1)[0]
REPO = {REPO!r}
BASE_SHA = {self.repo.base_sha!r}
BASE_TAG = {self.repo.base_tag!r}
SHA = {sha!r}
if path == f"repos/{{REPO}}/releases":
    # Emit two paginated pages to exercise multi-page JSON stream decoding.
    print(json.dumps([]))
    print(json.dumps([{{
        "tag_name": BASE_TAG,
        "draft": False,
        "published_at": "2026-12-01T10:00:00Z",
        "target_commitish": BASE_SHA,
        "author": {{"login": "github-actions[bot]", "type": "Bot", "id": 41898282}},
    }}]))
elif path == f"repos/{{REPO}}/commits/{{SHA}}/pulls":
    print(json.dumps([{{
        "number": 88,
        "state": "closed",
        "draft": False,
        "merged_at": "2026-12-16T11:00:00Z",
        "merge_commit_sha": SHA,
        "base": {{"ref": "main", "repo": {{"full_name": REPO}}}},
        "head": {{"sha": "{'d'*40}", "ref": "docs/cli", "repo": {{"full_name": REPO, "fork": False}}}},
    }}]))
elif path == f"repos/{{REPO}}/pulls/88":
    print(json.dumps({{
        "number": 88,
        "state": "closed",
        "draft": False,
        "merged": True,
        "merged_at": "2026-12-16T11:00:00Z",
        "merge_commit_sha": SHA,
        "base": {{"ref": "main", "repo": {{"full_name": REPO}}}},
        "head": {{"sha": "{'d'*40}", "ref": "docs/cli", "repo": {{"full_name": REPO, "fork": False}}}},
        "merged_by": {{"login": {PINNED_BOT_LOGIN!r}, "type": "Bot", "id": {PINNED_BOT_UID}}},
    }}))
elif path == f"apps/{PINNED_SLUG}":
    print(json.dumps({{"id": {PINNED_APP_ID}, "slug": {PINNED_SLUG!r}}}))
else:
    sys.stderr.write(f"unexpected endpoint: {{ep}}\\n")
    sys.exit(1)
""",
            encoding="utf-8",
        )
        os.chmod(mock_gh, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)

        env = os.environ.copy()
        env["GH_BIN"] = str(mock_gh)
        env["MOCK_GH_MODE"] = "ok"
        proc = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(BACKSTOP_SCRIPT),
                "--repo",
                REPO,
                "--sha",
                sha,
                "--required-workflow",
                WORKFLOW,
                "--repo-dir",
                str(self.repo.root),
                "--bypass-config",
                str(self.cfg_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"CLI failed unexpectedly:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("working-docs-bypass", proc.stdout)

        # API error must exit non-zero (fail closed).
        env["MOCK_GH_MODE"] = "error"
        proc_err = subprocess.run(
            [
                sys.executable,
                "-IB",
                str(BACKSTOP_SCRIPT),
                "--repo",
                REPO,
                "--sha",
                sha,
                "--required-workflow",
                WORKFLOW,
                "--repo-dir",
                str(self.repo.root),
                "--bypass-config",
                str(self.cfg_path),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc_err.returncode, 0)
        self.assertIn("FAIL:", proc_err.stderr)


class CheckWorkflowsWorkingDocsPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hogman-checkwf-test-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_check(self, *targets: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-IB", str(CHECK_WORKFLOWS_SCRIPT), *[str(t) for t in targets]],
            capture_output=True,
            text=True,
            check=False,
        )

    def _copy_real_workflows(self) -> Path:
        dst = self.tmp / "workflows"
        shutil.copytree(REPO_ROOT / ".github/workflows", dst)
        return dst

    def test_live_workflows_pass(self) -> None:
        proc = self._run_check(REPO_ROOT / ".github/workflows")
        self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")

    def test_reject_widened_paths_ignore_single_file(self) -> None:
        wf = self.tmp / "widened.yml"
        wf.write_text(
            """name: widened
on:
  pull_request:
    branches: [main]
    paths-ignore:
      - "docs/**"
jobs:
  ok:
    runs-on: ubuntu-24.04
    steps:
      - run: echo ok
""",
            encoding="utf-8",
        )
        proc = self._run_check(wf)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must equal exactly", proc.stderr)

    def test_reject_extra_entry_in_paths_ignore(self) -> None:
        wf = self.tmp / "extra.yml"
        wf.write_text(
            """name: extra
on:
  pull_request:
    branches: [main]
    paths-ignore:
      - "docs/ideas/**"
      - "docs/planning/**"
      - "README.md"
jobs:
  ok:
    runs-on: ubuntu-24.04
    steps:
      - run: echo ok
""",
            encoding="utf-8",
        )
        proc = self._run_check(wf)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must equal exactly", proc.stderr)

    def test_reject_paths_ignore_on_schedule(self) -> None:
        wf = self.tmp / "sched.yml"
        wf.write_text(
            """name: sched
on:
  schedule:
    - cron: "0 6 * * *"
      paths-ignore:
        - "docs/ideas/**"
        - "docs/planning/**"
jobs:
  ok:
    runs-on: ubuntu-24.04
    steps:
      - run: echo ok
""",
            encoding="utf-8",
        )
        proc = self._run_check(wf)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("on.schedule", proc.stderr)

    def test_reject_paths_ignore_on_workflow_dispatch(self) -> None:
        wf = self.tmp / "dispatch.yml"
        wf.write_text(
            """name: dispatch
on:
  workflow_dispatch:
    paths-ignore:
      - "docs/ideas/**"
      - "docs/planning/**"
jobs:
  ok:
    runs-on: ubuntu-24.04
    steps:
      - run: echo ok
""",
            encoding="utf-8",
        )
        proc = self._run_check(wf)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("on.workflow_dispatch", proc.stderr)

    def test_reject_missing_paths_ignore_on_required_check_workflows(self) -> None:
        for wf_name in ("e2e.yml", "security.yml", "vuln.yml"):
            wfs = self._copy_real_workflows()
            target = wfs / wf_name
            text = target.read_text(encoding="utf-8")
            text = text.replace(
                '    paths-ignore:\n      - "docs/ideas/**"\n      - "docs/planning/**"\n',
                "",
            )
            target.write_text(text, encoding="utf-8")
            proc = self._run_check(wfs)
            self.assertNotEqual(proc.returncode, 0, f"expected {wf_name} missing paths-ignore to fail")
            self.assertIn("missing 'on.pull_request.paths-ignore'", proc.stderr)
            shutil.rmtree(wfs)

    def test_reject_other_workflow_matching_working_docs(self) -> None:
        wfs = self._copy_real_workflows()
        (wfs / "extra-pr.yml").write_text(
            """name: extra-pr
on:
  pull_request:
    branches: [main]
    paths:
      - "**/*.md"
jobs:
  lint:
    runs-on: ubuntu-24.04
    steps:
      - run: echo lint
""",
            encoding="utf-8",
        )
        proc = self._run_check(wfs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("matches working-docs path", proc.stderr)

    def test_reject_push_main_without_working_docs_exclusion(self) -> None:
        wfs = self._copy_real_workflows()
        (wfs / "push-main.yml").write_text(
            """name: push-main
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-24.04
    steps:
      - run: echo check
""",
            encoding="utf-8",
        )
        proc = self._run_check(wfs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("targets 'main' with no working-docs exclusion", proc.stderr)

    def test_reject_release_yml_without_backstop_invocation(self) -> None:
        wfs = self._copy_real_workflows()
        rel = wfs / "release.yml"
        text = rel.read_text(encoding="utf-8")
        text = text.replace(
            "python3 -IB deploy/verify-working-docs-backstop.py",
            "# python3 -IB deploy/verify-working-docs-backstop.py",
        )
        rel.write_text(text, encoding="utf-8")
        proc = self._run_check(wfs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must invoke deploy/verify-working-docs-backstop.py", proc.stderr)

    def test_reject_pull_request_paths_on_required_check_workflow(self) -> None:
        wfs = self._copy_real_workflows()
        target = wfs / "e2e.yml"
        text = target.read_text(encoding="utf-8")
        text = text.replace(
            '    paths-ignore:\n      - "docs/ideas/**"\n      - "docs/planning/**"\n',
            '    paths:\n      - "core/**"\n',
        )
        target.write_text(text, encoding="utf-8")
        proc = self._run_check(wfs)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must not declare 'on.pull_request.paths'", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
