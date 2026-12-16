#!/usr/bin/env bash
# Offline unit & adversarial test suite for deploy/core-ci-green.sh,
# .github/workflows/security.yml path gates, and release.yml/promote.yml guards & parity.
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$DEPLOY_DIR/.." && pwd)"
SCRIPT="$DEPLOY_DIR/core-ci-green.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  echo "  PASS: $*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  echo "  FAIL: $*" >&2
}

# Fixed reference clock: 2026-12-13T12:00:00Z = 1797163200
NOW_EPOCH=1797163200
MAIN_SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
PR_HEAD_SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
OTHER_SHA="cccccccccccccccccccccccccccccccccccccccc"
REPO="galderwood/hogman"

STUB_GH="$TMP/mock-gh"
cat > "$STUB_GH" <<'PY'
#!/usr/bin/env python3
import datetime
import json
import os
import sys

REPO = "galderwood/hogman"
MAIN_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
PR_HEAD_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
OTHER_SHA = "cccccccccccccccccccccccccccccccccccccccc"
TREE_SAME = "1111111111111111111111111111111111111111"
TREE_DIFF = "2222222222222222222222222222222222222222"

REQ_JOBS = {
    "e2e.yml": [
        "changes",
        "quick checks (zsh, changelog, browser-ext)",
        "public-certificate pen compose",
        "go unit & fuzz (-race)",
        "windows client (go test)",
        "docker image builds",
        "prebuild e2e binaries",
        "pen core (core/test/run.sh)",
        "pen ACME (core/test/acme-pebble.sh)",
        "pen sidecar (core/test/sidecar-check.sh)",
        "pen (core/test/run.sh)",
    ],
    "vuln.yml": [
        "changes",
        "govulncheck (core/join)",
        "govulncheck (core/registrar)",
    ],
    "security.yml": [
        "changes",
        "staticcheck (core/join)",
        "staticcheck (core/registrar)",
        "zizmor (workflows)",
    ],
}

case = os.environ["MOCK_CASE"]
now = int(os.environ.get("MOCK_NOW", "1797163200"))
log_path = os.environ.get("MOCK_LOG", "")

args = sys.argv[1:]
if log_path:
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args) + "\n")

if not args or args[0] != "api":
    sys.stderr.write(f"unexpected gh args: {args}\n")
    sys.exit(1)

idx = 1
if idx < len(args) and args[idx] == "--paginate":
    idx += 1
if idx >= len(args):
    sys.stderr.write("missing api endpoint\n")
    sys.exit(1)
endpoint = args[idx]


def iso(offset_sec: int) -> str:
    dt = datetime.datetime.fromtimestamp(now - offset_sec, tz=datetime.timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def make_run(
    run_id: int,
    wf: str,
    sha: str,
    event: str = "pull_request",
    branch: str = "feat/example",
    status: str = "completed",
    conclusion: str = "success",
    attempt: int = 1,
    created_age: int = 3600,
    started_age: int | None = None,
    updated_age: int | None = None,
    repo: str = REPO,
    path: str | None = None,
    head_repo: str | None = REPO,
    head_fork: bool = False,
    pr_numbers: list[int] | None = None,
    html_url: str | None = None,
) -> dict:
    if started_age is None:
        started_age = max(0, created_age - 10)
    if updated_age is None:
        updated_age = max(0, started_age - 60)
    return {
        "id": run_id,
        "run_attempt": attempt,
        "path": path if path is not None else f".github/workflows/{wf}",
        "event": event,
        "head_branch": branch,
        "head_sha": sha,
        "status": status,
        "conclusion": conclusion,
        "created_at": iso(created_age),
        "run_started_at": iso(started_age),
        "updated_at": iso(updated_age),
        "html_url": html_url if html_url is not None else f"https://github.com/{repo}/actions/runs/{run_id}",
        "repository": {"full_name": repo},
        "head_repository": None if head_repo is None else {"full_name": head_repo, "fork": head_fork},
        "pull_requests": [{"number": n} for n in (pr_numbers or [])],
    }


def make_jobs(
    wf: str,
    run_id: int,
    attempt: int = 1,
    age: int = 3500,
    overrides: dict[str, dict] | None = None,
    omit: set[str] | None = None,
    extra: list[dict] | None = None,
) -> list[dict]:
    overrides = overrides or {}
    omit = omit or set()
    jobs = []
    for idx_j, name in enumerate(REQ_JOBS[wf], start=1):
        if name in omit:
            continue
        job = {
            "id": run_id * 100 + idx_j,
            "run_id": run_id,
            "run_attempt": attempt,
            "name": name,
            "status": "completed",
            "conclusion": "success",
            "started_at": iso(age),
            "completed_at": iso(max(0, age - 30)),
        }
        if name in overrides:
            job.update(overrides[name])
        jobs.append(job)
    if extra:
        jobs.extend(extra)
    return jobs


def make_pr(
    number: int = 46,
    merge_sha: str = MAIN_SHA,
    head_sha: str = PR_HEAD_SHA,
    head_ref: str = "feat/example",
    merged_at: str | None = "2026-12-13T11:30:00Z",
    state: str = "closed",
    draft: bool = False,
    base_ref: str = "main",
    base_repo: str = REPO,
    head_repo: str | None = REPO,
    head_fork: bool = False,
) -> dict:
    return {
        "number": number,
        "state": state,
        "draft": draft,
        "merged_at": merged_at,
        "merge_commit_sha": merge_sha,
        "base": {"ref": base_ref, "repo": {"full_name": base_repo}},
        "head": {
            "sha": head_sha,
            "ref": head_ref,
            "repo": None if head_repo is None else {"full_name": head_repo, "fork": head_fork},
        },
    }


def emit(obj) -> None:
    print(json.dumps(obj))
    sys.exit(0)


# Global API / malformed error tests.
if case == "api-error":
    sys.stderr.write("HTTP 500: internal server error\n")
    sys.exit(1)
if case == "malformed-json":
    print("not valid json {{{")
    sys.exit(0)
if case == "empty-response":
    sys.exit(0)

# Parse endpoint shape.
path_part, _, query_part = endpoint.partition("?")
qparams = {}
for kv in query_part.split("&"):
    if "=" in kv:
        k, v = kv.split("=", 1)
        qparams[k] = v

# 1. Commit tree lookups: repos/{repo}/commits/{sha}
if path_part.startswith(f"repos/{REPO}/commits/") and not path_part.endswith("/pulls"):
    csha = path_part.rsplit("/", 1)[-1]
    tree = TREE_SAME
    if case == "pr-tree-mismatch" and csha == PR_HEAD_SHA:
        tree = TREE_DIFF
    emit({"sha": csha, "commit": {"tree": {"sha": tree}}})

# 2. Pulls lookup: repos/{repo}/commits/{sha}/pulls
if path_part == f"repos/{REPO}/commits/{MAIN_SHA}/pulls":
    if case == "pr-none":
        emit([])
    if case == "pr-merge-sha-mismatch":
        emit([make_pr(merge_sha=OTHER_SHA)])
    if case == "pr-multiple":
        emit([make_pr(number=46), make_pr(number=47)])
    if case == "pr-unmerged":
        emit([make_pr(merged_at=None, state="open")])
    if case == "pr-wrong-base":
        emit([make_pr(base_ref="staging")])
    if case == "pr-fork-flag":
        emit([make_pr(head_fork=True)])
    if case == "pr-fork-repo":
        emit([make_pr(head_repo="contributor/hogman", head_fork=False)])
    if case == "pr-deleted-head-repo":
        emit([make_pr(head_repo=None)])
    if case == "pr-empty-pull-requests-dev-squash-pass":
        emit([make_pr(number=46, base_ref="main", head_ref="dev", head_sha=PR_HEAD_SHA, merge_sha=MAIN_SHA)])
    emit([make_pr()])

# 2b. Pulls lookup for PR head commit (used when run.pull_requests is empty after merge/branch delete)
if path_part == f"repos/{REPO}/commits/{PR_HEAD_SHA}/pulls":
    if case == "pr-empty-pull-requests-competing-pr":
        emit([make_pr(number=46, base_ref="main"), make_pr(number=99, base_ref="staging")])
    if case == "pr-empty-pull-requests-competing-dev-head":
        emit([make_pr(number=46, base_ref="main"), make_pr(number=98, base_ref="dev", head_sha=PR_HEAD_SHA, merge_sha=OTHER_SHA)])
    if case == "pr-empty-pull-requests-dev-squash-pass":
        emit([
            make_pr(number=46, base_ref="main", head_ref="dev", head_sha=PR_HEAD_SHA, merge_sha=MAIN_SHA),
            make_pr(number=45, base_ref="dev", head_ref="feat/subpen", head_sha=OTHER_SHA, merge_sha=PR_HEAD_SHA),
        ])
    if case == "pr-empty-pull-requests-no-head-pulls":
        emit([])
    emit([make_pr(number=46, base_ref="main")])

# 3. Workflow runs list: repos/{repo}/actions/workflows/{wf}/runs
if path_part.startswith(f"repos/{REPO}/actions/workflows/") and path_part.endswith("/runs"):
    wf = path_part.split("/")[-2]
    head_sha = qparams.get("head_sha", "")
    wf_base_id = {"e2e.yml": 1000, "vuln.yml": 2000, "security.yml": 3000}[wf]

    if head_sha == MAIN_SHA:
        if case == "main-dispatch-pass":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 1, wf, MAIN_SHA, event="workflow_dispatch", branch="main")
            ]})
        if case == "main-unlisted-skipped-job":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 4, wf, MAIN_SHA, event="workflow_dispatch", branch="main")
            ]})
        if case == "main-push-pass":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 2, wf, MAIN_SHA, event="push", branch="main")
            ]})
        if case == "main-schedule-pass":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 3, wf, MAIN_SHA, event="schedule", branch="main")
            ]})
        if case == "main-failed-no-pr-fallback":
            emit({"total_count": 2, "workflow_runs": [
                make_run(wf_base_id + 1, wf, MAIN_SHA, event="workflow_dispatch", branch="main", created_age=7200, conclusion="success"),
                make_run(wf_base_id + 2, wf, MAIN_SHA, event="workflow_dispatch", branch="main", created_age=1800, conclusion="failure"),
            ]})
        if case == "main-wrong-branch-ignored":
            # A workflow_dispatch run on a non-main branch must NOT satisfy Check 1; falls through to PR check (which passes).
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 1, wf, MAIN_SHA, event="workflow_dispatch", branch="not-main")
            ]})
        emit({"total_count": 0, "workflow_runs": []})

    if head_sha == PR_HEAD_SHA:
        if case in (
            "pr-pass",
            "pr-pass-paginated",
            "pr-pass-advisory-skipped",
            "pr-pass-advisory-failed",
            "pr-unlisted-skipped-job",
            "pr-unlisted-neutral-job",
            "pr-unlisted-failed-job",
            "pr-non-allowlisted-advisory",
            "main-wrong-branch-ignored",
        ):
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 10, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case == "pr-attempt2-pass":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 11, wf, PR_HEAD_SHA, attempt=2, pr_numbers=[46])
            ]})
        if case == "pr-vuln-fresh-23h":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 12, wf, PR_HEAD_SHA, created_age=23 * 3600, started_age=23 * 3600 - 5, updated_age=23 * 3600 - 30, pr_numbers=[46])
            ]})
        if case == "pr-vuln-exact-24h":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 13, wf, PR_HEAD_SHA, created_age=86400, started_age=86400, updated_age=86300, pr_numbers=[46])
            ]})
        if case == "pr-vuln-stale-25h":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 14, wf, PR_HEAD_SHA, created_age=25 * 3600, started_age=25 * 3600 - 5, updated_age=25 * 3600 - 30, pr_numbers=[46])
            ]})
        if case == "pr-vuln-stale-created-fresh-updated":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 15, wf, PR_HEAD_SHA, created_age=25 * 3600, started_age=1800, updated_age=1700, attempt=2, pr_numbers=[46])
            ]})
        if case == "pr-vuln-stale-job-ts":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 16, wf, PR_HEAD_SHA, created_age=1800, started_age=1800, updated_age=1700, attempt=2, pr_numbers=[46])
            ]})
        if case == "pr-72h-fresh-71h":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 17, wf, PR_HEAD_SHA, created_age=71 * 3600, started_age=71 * 3600 - 5, updated_age=71 * 3600 - 30, pr_numbers=[46])
            ]})
        if case == "pr-72h-exact":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 18, wf, PR_HEAD_SHA, created_age=259200, started_age=259200, updated_age=259100, pr_numbers=[46])
            ]})
        if case == "pr-72h-stale-73h":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 19, wf, PR_HEAD_SHA, created_age=73 * 3600, started_age=73 * 3600 - 5, updated_age=73 * 3600 - 30, pr_numbers=[46])
            ]})
        if case == "pr-skipped-job":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 20, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case == "pr-neutral-job":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 21, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case == "pr-missing-job":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 22, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case == "pr-newer-failed":
            emit({"total_count": 2, "workflow_runs": [
                make_run(wf_base_id + 30, wf, PR_HEAD_SHA, created_age=7200, conclusion="success", pr_numbers=[46]),
                make_run(wf_base_id + 31, wf, PR_HEAD_SHA, created_age=1800, conclusion="failure", pr_numbers=[46]),
            ]})
        if case == "pr-newer-in-progress":
            emit({"total_count": 2, "workflow_runs": [
                make_run(wf_base_id + 32, wf, PR_HEAD_SHA, created_age=7200, conclusion="success", pr_numbers=[46]),
                make_run(wf_base_id + 33, wf, PR_HEAD_SHA, created_age=600, status="in_progress", conclusion="", pr_numbers=[46]),
            ]})
        if case == "pr-stale-attempt-race":
            # List reports attempt 1 green, live run detail reports attempt 2 failed.
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 34, wf, PR_HEAD_SHA, attempt=1, conclusion="success", pr_numbers=[46])
            ]})
        if case == "pr-wrong-event-prt":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 40, wf, PR_HEAD_SHA, event="pull_request_target", pr_numbers=[46])
            ]})
        if case == "pr-wrong-path":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 41, wf, PR_HEAD_SHA, path=".github/workflows/spoof.yml", pr_numbers=[46])
            ]})
        if case == "pr-wrong-repo":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 42, wf, PR_HEAD_SHA, repo="other/hogman", pr_numbers=[46])
            ]})
        if case == "pr-wrong-pr-number":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 43, wf, PR_HEAD_SHA, pr_numbers=[999])
            ]})
        if case == "pr-bad-url":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 44, wf, PR_HEAD_SHA, pr_numbers=[46], html_url="https://evil.example/actions/runs/1")
            ]})
        if case == "pr-null-head-repo":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 45, wf, PR_HEAD_SHA, head_repo=None, pr_numbers=[46])
            ]})
        if case == "pr-null-head-repo-live":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 46, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case in (
            "pr-empty-pull-requests-pass",
            "pr-empty-pull-requests-dev-squash-pass",
            "pr-empty-pull-requests-competing-pr",
            "pr-empty-pull-requests-competing-dev-head",
            "pr-empty-pull-requests-no-head-pulls",
        ):
            branch = "dev" if case == "pr-empty-pull-requests-dev-squash-pass" else "feat/example"
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 47, wf, PR_HEAD_SHA, branch=branch, pr_numbers=[])
            ]})
        if case == "pr-empty-pull-requests-live":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 48, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case in ("pr-missing-job-started-at", "pr-missing-job-completed-at"):
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 49, wf, PR_HEAD_SHA, pr_numbers=[46])
            ]})
        if case == "pr-mismatched-head-branch":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 50, wf, PR_HEAD_SHA, branch="other/branch", pr_numbers=[46])
            ]})
        if case == "pr-mismatched-head-branch-live":
            emit({"total_count": 1, "workflow_runs": [
                make_run(wf_base_id + 51, wf, PR_HEAD_SHA, branch="feat/example", pr_numbers=[46])
            ]})
        emit({"total_count": 0, "workflow_runs": []})

# 4. Run detail: repos/{repo}/actions/runs/{run_id}
if path_part.startswith(f"repos/{REPO}/actions/runs/") and "/attempts/" not in path_part:
    run_id = int(path_part.rsplit("/", 1)[-1])
    wf = {1: "e2e.yml", 2: "vuln.yml", 3: "security.yml"}[run_id // 1000]
    rem = run_id % 1000

    if rem == 1 and case == "main-dispatch-pass":
        emit(make_run(run_id, wf, MAIN_SHA, event="workflow_dispatch", branch="main"))
    if rem == 2 and case == "main-push-pass":
        emit(make_run(run_id, wf, MAIN_SHA, event="push", branch="main"))
    if rem == 3 and case == "main-schedule-pass":
        emit(make_run(run_id, wf, MAIN_SHA, event="schedule", branch="main"))
    if rem == 4 and case == "main-unlisted-skipped-job":
        emit(make_run(run_id, wf, MAIN_SHA, event="workflow_dispatch", branch="main"))
    if rem == 2 and case == "main-failed-no-pr-fallback":
        emit(make_run(run_id, wf, MAIN_SHA, event="workflow_dispatch", branch="main", created_age=1800, conclusion="failure"))
    if rem == 10:
        emit(make_run(run_id, wf, PR_HEAD_SHA, pr_numbers=[46]))
    if rem == 11:
        emit(make_run(run_id, wf, PR_HEAD_SHA, attempt=2, pr_numbers=[46]))
    if rem == 12:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=23 * 3600, started_age=23 * 3600 - 5, updated_age=23 * 3600 - 30, pr_numbers=[46]))
    if rem == 13:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=86400, started_age=86400, updated_age=86300, pr_numbers=[46]))
    if rem == 14:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=25 * 3600, started_age=25 * 3600 - 5, updated_age=25 * 3600 - 30, pr_numbers=[46]))
    if rem == 15:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=25 * 3600, started_age=1800, updated_age=1700, attempt=2, pr_numbers=[46]))
    if rem == 16:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=1800, started_age=1800, updated_age=1700, attempt=2, pr_numbers=[46]))
    if rem == 17:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=71 * 3600, started_age=71 * 3600 - 5, updated_age=71 * 3600 - 30, pr_numbers=[46]))
    if rem == 18:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=259200, started_age=259200, updated_age=259100, pr_numbers=[46]))
    if rem == 19:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=73 * 3600, started_age=73 * 3600 - 5, updated_age=73 * 3600 - 30, pr_numbers=[46]))
    if rem in (20, 21, 22):
        emit(make_run(run_id, wf, PR_HEAD_SHA, pr_numbers=[46]))
    if rem == 31:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=1800, conclusion="failure", pr_numbers=[46]))
    if rem == 33:
        emit(make_run(run_id, wf, PR_HEAD_SHA, created_age=600, status="in_progress", conclusion="", pr_numbers=[46]))
    if rem == 34:
        emit(make_run(run_id, wf, PR_HEAD_SHA, attempt=2, status="completed", conclusion="failure", pr_numbers=[46]))
    if rem == 44:
        emit(make_run(run_id, wf, PR_HEAD_SHA, pr_numbers=[46], html_url="https://evil.example/actions/runs/1"))
    if rem == 46:
        emit(make_run(run_id, wf, PR_HEAD_SHA, head_repo=None, pr_numbers=[46]))
    if rem == 47:
        branch = "dev" if case == "pr-empty-pull-requests-dev-squash-pass" else "feat/example"
        emit(make_run(run_id, wf, PR_HEAD_SHA, branch=branch, pr_numbers=[]))
    if rem == 48:
        emit(make_run(run_id, wf, PR_HEAD_SHA, pr_numbers=[]))
    if rem == 49:
        emit(make_run(run_id, wf, PR_HEAD_SHA, pr_numbers=[46]))
    if rem == 51:
        emit(make_run(run_id, wf, PR_HEAD_SHA, branch="other/branch", pr_numbers=[46]))

# 5. Paginated attempt jobs: repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs
if "/attempts/" in path_part and path_part.endswith("/jobs"):
    parts = path_part.split("/")
    run_id = int(parts[-4])
    attempt = int(parts[-2])
    wf = {1: "e2e.yml", 2: "vuln.yml", 3: "security.yml"}[run_id // 1000]

    if case == "pr-pass-paginated":
        all_jobs = make_jobs(wf, run_id, attempt=attempt)
        mid = len(all_jobs) // 2
        # Emit two concatenated JSON pages just like `gh api --paginate`.
        print(json.dumps({"total_count": len(all_jobs), "jobs": all_jobs[:mid]}))
        print(json.dumps({"total_count": len(all_jobs), "jobs": all_jobs[mid:]}))
        sys.exit(0)
    if case == "pr-pass-advisory-skipped":
        extra = [
            {"id": 9991, "run_id": run_id, "run_attempt": attempt, "name": "gosec (advisory, core/join)", "status": "completed", "conclusion": "skipped"},
            {"id": 9992, "run_id": run_id, "run_attempt": attempt, "name": "gosec (advisory, core/registrar)", "status": "completed", "conclusion": "skipped"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 2, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case == "pr-pass-advisory-failed":
        extra = [
            {"id": 9991, "run_id": run_id, "run_attempt": attempt, "name": "gosec (advisory, core/join)", "status": "completed", "conclusion": "failure"},
            {"id": 9992, "run_id": run_id, "run_attempt": attempt, "name": "gosec (advisory, core/registrar)", "status": "completed", "conclusion": "skipped"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 2, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case in ("pr-unlisted-skipped-job", "main-unlisted-skipped-job"):
        extra = [
            {"id": 9993, "run_id": run_id, "run_attempt": attempt, "name": "new-future-check (smoke)", "status": "completed", "conclusion": "skipped"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 1, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case == "pr-unlisted-neutral-job":
        extra = [
            {"id": 9994, "run_id": run_id, "run_attempt": attempt, "name": "new-future-check (smoke)", "status": "completed", "conclusion": "neutral"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 1, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case == "pr-unlisted-failed-job":
        extra = [
            {"id": 9995, "run_id": run_id, "run_attempt": attempt, "name": "new-future-check (smoke)", "status": "completed", "conclusion": "failure"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 1, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case == "pr-non-allowlisted-advisory":
        extra = [
            {"id": 9996, "run_id": run_id, "run_attempt": attempt, "name": "gosec (advisory, core/other)", "status": "completed", "conclusion": "skipped"},
        ]
        emit({"total_count": len(REQ_JOBS[wf]) + 1, "jobs": make_jobs(wf, run_id, attempt=attempt, extra=extra)})
    if case == "pr-skipped-job":
        skip_target = {
            "e2e.yml": "windows client (go test)",
            "vuln.yml": "govulncheck (core/join)",
            "security.yml": "zizmor (workflows)",
        }[wf]
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, overrides={skip_target: {"conclusion": "skipped"}})})
    if case == "pr-neutral-job":
        target = {
            "e2e.yml": "pen (core/test/run.sh)",
            "vuln.yml": "govulncheck (core/registrar)",
            "security.yml": "staticcheck (core/join)",
        }[wf]
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, overrides={target: {"conclusion": "neutral"}})})
    if case == "pr-missing-job":
        omit_target = {
            "e2e.yml": "pen sidecar (core/test/sidecar-check.sh)",
            "vuln.yml": "govulncheck (core/registrar)",
            "security.yml": "staticcheck (core/registrar)",
        }[wf]
        emit({"total_count": len(REQ_JOBS[wf]) - 1, "jobs": make_jobs(wf, run_id, attempt=attempt, omit={omit_target})})
    if case == "pr-vuln-stale-job-ts":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, overrides={"govulncheck (core/join)": {"started_at": iso(25 * 3600), "completed_at": iso(25 * 3600 - 30), "run_attempt": 1}})})
    if case == "pr-vuln-fresh-23h":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, age=23 * 3600 - 10)})
    if case == "pr-vuln-exact-24h":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, age=86400)})
    if case == "pr-72h-fresh-71h":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, age=71 * 3600 - 10)})
    if case == "pr-72h-exact":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, age=259200)})
    if case == "pr-missing-job-started-at":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, overrides={"changes": {"started_at": None}})})
    if case == "pr-missing-job-completed-at":
        emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt, overrides={"changes": {"completed_at": ""}})})

    emit({"total_count": len(REQ_JOBS[wf]), "jobs": make_jobs(wf, run_id, attempt=attempt)})

sys.stderr.write(f"unhandled mock endpoint for case={case}: {endpoint}\n")
sys.exit(1)
PY
chmod 0755 "$STUB_GH"

run_case() {
  local label="$1" mock_case="$2" wf="$3" want_rc="$4" want_source="$5" want_reused="$6"
  local log="$TMP/gh.log" out="" err="" rc=0
  : > "$log"
  set +e
  out="$(MOCK_CASE="$mock_case" MOCK_NOW="$NOW_EPOCH" MOCK_LOG="$log" GH_BIN="$STUB_GH" \
    "$SCRIPT" --repo "$REPO" --sha "$MAIN_SHA" --workflow "$wf" --now "$NOW_EPOCH" --format json 2>"$TMP/err.txt")"
  rc=$?
  set -e
  err="$(cat "$TMP/err.txt")"

  if [ "$rc" -ne "$want_rc" ]; then
    fail "$label: exit=$rc (want $want_rc) out=$out err=$err"
    return
  fi
  if [ "$want_rc" -eq 2 ]; then
    pass "$label (exit 2 as expected)"
    return
  fi

  local got_source got_reused
  if ! got_source="$(jq -r '.source // ""' <<<"$out" 2>/dev/null)" || ! got_reused="$(jq -r '.reused' <<<"$out" 2>/dev/null)"; then
    fail "$label: invalid JSON output: $out"
    return
  fi
  if [ "$got_source" != "$want_source" ] || [ "$got_reused" != "$want_reused" ]; then
    fail "$label: got source=$got_source reused=$got_reused (want source=$want_source reused=$want_reused) out=$out"
    return
  fi
  if [ "$want_source" = "pr-reuse" ]; then
    local got_pr got_head got_id got_att got_url
    got_pr="$(jq -r '.pr_number // ""' <<<"$out")"
    got_head="$(jq -r '.pr_head_sha // ""' <<<"$out")"
    got_id="$(jq -r '.run_id // ""' <<<"$out")"
    got_att="$(jq -r '.run_attempt // ""' <<<"$out")"
    got_url="$(jq -r '.run_url // ""' <<<"$out")"
    if [ "$got_pr" != "46" ] || [ "$got_head" != "$PR_HEAD_SHA" ] || [ -z "$got_id" ] || [ -z "$got_att" ] || [ -z "$got_url" ]; then
      fail "$label: incomplete pr-reuse fields: $out"
      return
    fi
  fi
  if [ "$want_source" = "main" ]; then
    if grep -q "/pulls" "$log"; then
      fail "$label: direct main check unexpectedly queried /pulls: $(cat "$log")"
      return
    fi
  fi
  pass "$label"
}

echo "Running core-ci-green.sh unit & adversarial tests..."

# 1. Clean PR reuse pass across all 3 allowed workflows (+ github-output format).
for wf in e2e.yml vuln.yml security.yml; do
  run_case "PR reuse pass ($wf)" "pr-pass" "$wf" 0 "pr-reuse" "true"
done

kv_out="$(MOCK_CASE="pr-pass" MOCK_NOW="$NOW_EPOCH" GH_BIN="$STUB_GH" \
  "$SCRIPT" --repo "$REPO" --sha "$MAIN_SHA" --workflow e2e.yml --now "$NOW_EPOCH" --format github-output)"
if grep -qx 'reused=true' <<<"$kv_out" \
  && grep -qx 'source=pr-reuse' <<<"$kv_out" \
  && grep -qx 'pr_number=46' <<<"$kv_out" \
  && grep -qx "pr_head_sha=$PR_HEAD_SHA" <<<"$kv_out" \
  && grep -qx 'run_id=1010' <<<"$kv_out" \
  && grep -qx 'run_attempt=1' <<<"$kv_out"; then
  pass "PR reuse --format github-output fields"
else
  fail "PR reuse --format github-output mismatch: $kv_out"
fi

# 2. Direct main green run pass (workflow_dispatch, push, schedule).
run_case "Direct main workflow_dispatch pass (e2e.yml)" "main-dispatch-pass" "e2e.yml" 0 "main" "true"
run_case "Direct main push pass (vuln.yml)" "main-push-pass" "vuln.yml" 0 "main" "true"
run_case "Direct main schedule pass (security.yml)" "main-schedule-pass" "security.yml" 0 "main" "true"
run_case "Non-main branch dispatch ignored -> falls through to PR reuse" "main-wrong-branch-ignored" "e2e.yml" 0 "pr-reuse" "true"

# 3. Tree mismatch -> REJECTS.
run_case "Tree mismatch rejected (e2e.yml)" "pr-tree-mismatch" "e2e.yml" 1 "none" "false"
run_case "Tree mismatch rejected (vuln.yml)" "pr-tree-mismatch" "vuln.yml" 1 "none" "false"

# 4. Stale / fresh vuln.yml (24h bound).
run_case "vuln.yml fresh 23h passes" "pr-vuln-fresh-23h" "vuln.yml" 0 "pr-reuse" "true"
run_case "vuln.yml exact 24h boundary passes" "pr-vuln-exact-24h" "vuln.yml" 0 "pr-reuse" "true"
run_case "vuln.yml stale 25h rejected" "pr-vuln-stale-25h" "vuln.yml" 1 "none" "false"
run_case "vuln.yml stale created_at with fresh updated_at rejected" "pr-vuln-stale-created-fresh-updated" "vuln.yml" 1 "none" "false"
run_case "vuln.yml partial rerun copied stale job timestamp rejected" "pr-vuln-stale-job-ts" "vuln.yml" 1 "none" "false"

# 5. Stale / fresh e2e.yml & security.yml (72h bound).
run_case "e2e.yml fresh 71h passes" "pr-72h-fresh-71h" "e2e.yml" 0 "pr-reuse" "true"
run_case "e2e.yml exact 72h boundary passes" "pr-72h-exact" "e2e.yml" 0 "pr-reuse" "true"
run_case "e2e.yml stale 73h rejected" "pr-72h-stale-73h" "e2e.yml" 1 "none" "false"
run_case "security.yml fresh 71h passes" "pr-72h-fresh-71h" "security.yml" 0 "pr-reuse" "true"
run_case "security.yml stale 73h rejected" "pr-72h-stale-73h" "security.yml" 1 "none" "false"

# 6. Skipped / neutral / unlisted jobs -> REJECTS; explicit advisory allowlist (gosec in security.yml) -> PASSES.
run_case "Skipped required job rejected (e2e.yml windows client)" "pr-skipped-job" "e2e.yml" 1 "none" "false"
run_case "Skipped required job rejected (vuln.yml govulncheck)" "pr-skipped-job" "vuln.yml" 1 "none" "false"
run_case "Skipped required job rejected (security.yml zizmor)" "pr-skipped-job" "security.yml" 1 "none" "false"
run_case "Neutral required job rejected (security.yml staticcheck)" "pr-neutral-job" "security.yml" 1 "none" "false"
run_case "Advisory gosec skipped still passes (security.yml)" "pr-pass-advisory-skipped" "security.yml" 0 "pr-reuse" "true"
run_case "Advisory gosec failure still passes (security.yml)" "pr-pass-advisory-failed" "security.yml" 0 "pr-reuse" "true"
run_case "Advisory-named skipped job rejected on e2e.yml (empty allowlist)" "pr-pass-advisory-skipped" "e2e.yml" 1 "none" "false"
run_case "Advisory-named skipped job rejected on vuln.yml (empty allowlist)" "pr-pass-advisory-skipped" "vuln.yml" 1 "none" "false"
run_case "Non-allowlisted gosec module skipped rejected on security.yml" "pr-non-allowlisted-advisory" "security.yml" 1 "none" "false"
run_case "Unlisted future skipped job rejected on e2e.yml (PR reuse)" "pr-unlisted-skipped-job" "e2e.yml" 1 "none" "false"
run_case "Unlisted future skipped job rejected on vuln.yml (PR reuse)" "pr-unlisted-skipped-job" "vuln.yml" 1 "none" "false"
run_case "Unlisted future skipped job rejected on security.yml (PR reuse)" "pr-unlisted-skipped-job" "security.yml" 1 "none" "false"
run_case "Unlisted future neutral job rejected on e2e.yml (PR reuse)" "pr-unlisted-neutral-job" "e2e.yml" 1 "none" "false"
run_case "Unlisted future failed job rejected on security.yml (PR reuse)" "pr-unlisted-failed-job" "security.yml" 1 "none" "false"
run_case "Unlisted future skipped job rejected on direct main run (e2e.yml)" "main-unlisted-skipped-job" "e2e.yml" 1 "none" "false"

# 7. Missing required jobs -> REJECTS.
run_case "Missing required job rejected (e2e.yml pen sidecar)" "pr-missing-job" "e2e.yml" 1 "none" "false"
run_case "Missing required job rejected (vuln.yml registrar)" "pr-missing-job" "vuln.yml" 1 "none" "false"
run_case "Missing required job rejected (security.yml registrar)" "pr-missing-job" "security.yml" 1 "none" "false"

# 8. Fork / cross-repo PRs -> REJECTS.
run_case "Fork PR (head.repo.fork=true) rejected" "pr-fork-flag" "e2e.yml" 1 "none" "false"
run_case "Cross-repo PR (head.repo.full_name!=repo) rejected" "pr-fork-repo" "e2e.yml" 1 "none" "false"
run_case "Deleted fork PR (head.repo=null) rejected" "pr-deleted-head-repo" "e2e.yml" 1 "none" "false"

# 9. Non-latest attempt / newer failed or pending run -> REJECTS; clean attempt 2 -> PASSES.
run_case "Newer failed PR run rejected" "pr-newer-failed" "e2e.yml" 1 "none" "false"
run_case "Newer in_progress PR run rejected" "pr-newer-in-progress" "e2e.yml" 1 "none" "false"
run_case "Stale attempt race (listed=1 live=2 failed) rejected" "pr-stale-attempt-race" "e2e.yml" 1 "none" "false"
run_case "Failed main run fails closed (never falls back to PR)" "main-failed-no-pr-fallback" "vuln.yml" 1 "none" "false"
run_case "Clean attempt 2 passes (run_attempt=2)" "pr-attempt2-pass" "e2e.yml" 0 "pr-reuse" "true"

# 10. RELEASE_SHA != pr.merge_commit_sha / non-PR / ambiguous / unmerged / wrong base -> REJECTS.
run_case "Non-PR commit (pulls=[]) rejected" "pr-none" "e2e.yml" 1 "none" "false"
run_case "RELEASE_SHA != pr.merge_commit_sha rejected" "pr-merge-sha-mismatch" "e2e.yml" 1 "none" "false"
run_case "Multiple matching PRs rejected" "pr-multiple" "e2e.yml" 1 "none" "false"
run_case "Unmerged PR rejected" "pr-unmerged" "e2e.yml" 1 "none" "false"
run_case "Non-main base ref PR rejected" "pr-wrong-base" "e2e.yml" 1 "none" "false"

# 11. Wrong workflow path, pull_request_target, wrong repo, wrong PR number, bad URL -> REJECTS.
run_case "pull_request_target event rejected" "pr-wrong-event-prt" "e2e.yml" 1 "none" "false"
run_case "Wrong workflow path rejected" "pr-wrong-path" "e2e.yml" 1 "none" "false"
run_case "Wrong repository rejected" "pr-wrong-repo" "e2e.yml" 1 "none" "false"
run_case "Wrong PR number in run.pull_requests rejected" "pr-wrong-pr-number" "e2e.yml" 1 "none" "false"
run_case "Unexpected external html_url rejected" "pr-bad-url" "e2e.yml" 1 "none" "false"
run_case "Null head_repository on PR run list rejected (HGA-046)" "pr-null-head-repo" "e2e.yml" 1 "none" "false"
run_case "Null head_repository on live PR run detail rejected (HGA-046)" "pr-null-head-repo-live" "e2e.yml" 1 "none" "false"
run_case "Empty pull_requests on merged PR with single main PR passes (HGA-046)" "pr-empty-pull-requests-pass" "e2e.yml" 0 "pr-reuse" "true"
run_case "Empty pull_requests on dev->main release PR whose head is squash/merge commit of a dev PR passes" "pr-empty-pull-requests-dev-squash-pass" "e2e.yml" 0 "pr-reuse" "true"
run_case "Empty pull_requests on live detail with single main PR passes (HGA-046)" "pr-empty-pull-requests-live" "e2e.yml" 0 "pr-reuse" "true"
run_case "Empty pull_requests with competing non-main PR on head SHA rejected (HGA-046)" "pr-empty-pull-requests-competing-pr" "e2e.yml" 1 "none" "false"
run_case "Empty pull_requests with competing dev PR sharing head SHA rejected" "pr-empty-pull-requests-competing-dev-head" "e2e.yml" 1 "none" "false"
run_case "Empty pull_requests with no head-commit PRs rejected (HGA-046)" "pr-empty-pull-requests-no-head-pulls" "e2e.yml" 1 "none" "false"
run_case "Mismatched head_branch on PR run list rejected (HGA-046)" "pr-mismatched-head-branch" "e2e.yml" 1 "none" "false"
run_case "Mismatched head_branch on live PR run detail rejected (HGA-046)" "pr-mismatched-head-branch-live" "e2e.yml" 1 "none" "false"
run_case "Missing job started_at timestamp rejected (HGA-046)" "pr-missing-job-started-at" "e2e.yml" 1 "none" "false"
run_case "Missing job completed_at timestamp rejected (HGA-046)" "pr-missing-job-completed-at" "e2e.yml" 1 "none" "false"

# 12. Refused workflows (build.yml / unknown), invalid CLI args, API errors -> exit 2.
run_case "build.yml explicitly refused (exit 2)" "pr-pass" "build.yml" 2 "" ""
run_case "Unknown workflow refused (exit 2)" "pr-pass" "macos-client.yml" 2 "" ""
run_case "Path-traversal workflow refused (exit 2)" "pr-pass" "../e2e.yml" 2 "" ""
run_case "API HTTP failure exits 2 (fail closed)" "api-error" "e2e.yml" 2 "" ""
run_case "Malformed JSON exits 2 (fail closed)" "malformed-json" "e2e.yml" 2 "" ""
run_case "Empty API response exits 2 (fail closed)" "empty-response" "e2e.yml" 2 "" ""

set +e
GH_BIN="$STUB_GH" "$SCRIPT" --repo "$REPO" --sha "not-a-sha" --workflow e2e.yml >/dev/null 2>&1
bad_sha_rc=$?
set -e
if [ "$bad_sha_rc" -eq 2 ]; then
  pass "Invalid SHA refused (exit 2)"
else
  fail "Invalid SHA exited $bad_sha_rc (want 2)"
fi

# 13. Multi-page paginated jobs response passes.
run_case "Multi-page paginated jobs response passes (e2e.yml)" "pr-pass-paginated" "e2e.yml" 0 "pr-reuse" "true"

# 14. Live workflow job-name parity: required + advisory allowlists match YAML 1-to-1.
if python3 -IB - "$REPO_DIR" "$SCRIPT" <<'PY'
import json, subprocess, sys
from pathlib import Path

repo_dir = Path(sys.argv[1])
script = sys.argv[2]

def load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except ModuleNotFoundError:
        out = subprocess.check_output(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(path)],
            text=True,
        )
        return json.loads(out)

for wf in ("e2e.yml", "vuln.yml", "security.yml"):
    data = load_yaml(repo_dir / ".github/workflows" / wf)
    yaml_required = []
    yaml_advisory = []
    for jid, job in data["jobs"].items():
        name = job.get("name", jid)
        if wf == "security.yml" and jid == "gosec":
            modules = job.get("strategy", {}).get("matrix", {}).get("module", [])
            if not modules:
                sys.stderr.write("security.yml gosec job missing strategy.matrix.module\n")
                sys.exit(1)
            for mod in modules:
                yaml_advisory.append(name.replace("${{ matrix.module }}", mod))
            continue
        yaml_required.append(name)
    got_req = [line for line in subprocess.check_output([script, "--list-required-jobs", wf], text=True).splitlines() if line]
    if set(got_req) != set(yaml_required) or len(got_req) != len(yaml_required):
        sys.stderr.write(f"required-job parity mismatch for {wf}: script={got_req!r}, yaml={yaml_required!r}\n")
        sys.exit(1)
    got_adv = [line for line in subprocess.check_output([script, "--list-advisory-jobs", wf], text=True).splitlines() if line]
    if set(got_adv) != set(yaml_advisory) or len(got_adv) != len(yaml_advisory):
        sys.stderr.write(f"advisory-job parity mismatch for {wf}: script={got_adv!r}, yaml={yaml_advisory!r}\n")
        sys.exit(1)
PY
then
  pass "Live workflow required + advisory job parity (e2e.yml, vuln.yml, security.yml)"
else
  fail "Live workflow required + advisory job parity mismatch"
fi

# 15. security.yml changes classifier: runs zizmor on Go-only PRs, skips all on docs-only PRs.
if python3 -IB - "$REPO_DIR/.github/workflows/security.yml" "$TMP" <<'PY'
import json, os, subprocess, sys
from pathlib import Path

sec_path = Path(sys.argv[1])
tmp = Path(sys.argv[2])

try:
    import yaml  # type: ignore
    data = yaml.safe_load(sec_path.read_text(encoding="utf-8"))
except ModuleNotFoundError:
    out = subprocess.check_output(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(sec_path)],
        text=True,
    )
    data = json.loads(out)

script = None
for step in data["jobs"]["changes"]["steps"]:
    if step.get("id") == "changes":
        script = step["run"]
        break
assert script, "missing changes step in security.yml"

def eval_changed(files: list[str]) -> dict[str, str]:
    repo = tmp / f"sec-repo-{len(os.listdir(tmp))}"
    repo.mkdir()
    def git(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    git("init")
    git("config", "user.name", "test")
    git("config", "user.email", "test@example.com")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    git("add", "README.md")
    git("commit", "-m", "base")
    git("checkout", "-b", "pr")
    for rel in files:
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("changed\n", encoding="utf-8")
        git("add", rel)
    git("commit", "-m", "pr change")
    git("checkout", "-")
    git("merge", "--no-ff", "pr", "-m", "merge pr")
    gh_out = repo / "gh_out.txt"
    gh_out.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env["GITHUB_EVENT_NAME"] = "pull_request"
    env["GITHUB_OUTPUT"] = str(gh_out)
    subprocess.run(["bash", "-c", script], cwd=str(repo), env=env, check=True, stdout=subprocess.DEVNULL)
    res = {}
    for line in gh_out.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k] = v
    return res

go_only = eval_changed(["core/join/main.go"])
if go_only.get("run_go") != "true" or go_only.get("run_zizmor") != "true":
    sys.stderr.write(f"Go-only PR expected run_go=true run_zizmor=true, got {go_only}\n")
    sys.exit(1)

docs_only = eval_changed(["docs/guide.md", "README.md", "changelog.d/x.fixed.md"])
if docs_only.get("run_go") != "false" or docs_only.get("run_zizmor") != "false":
    sys.stderr.write(f"Docs-only PR expected run_go=false run_zizmor=false, got {docs_only}\n")
    sys.exit(1)

wf_only = eval_changed([".github/workflows/release.yml"])
if wf_only.get("run_go") != "false" or wf_only.get("run_zizmor") != "true":
    sys.stderr.write(f"Workflow-only PR expected run_go=false run_zizmor=true, got {wf_only}\n")
    sys.exit(1)
PY
then
  pass "security.yml path gate (Go-only runs zizmor+staticcheck; docs-only skips all)"
else
  fail "security.yml path gate check failed"
fi

# 16. release.yml invariants + check-workflows.py + promote.yml body compatibility.
if python3 -IB "$DEPLOY_DIR/check-workflows.py" "$REPO_DIR/.github/workflows" >/dev/null \
  && python3 -IB - "$REPO_DIR/.github/workflows/release.yml" <<'PY'
import json, re, subprocess, sys
from pathlib import Path

rel_path = Path(sys.argv[1])
raw = rel_path.read_text(encoding="utf-8")
try:
    import yaml  # type: ignore
    data = yaml.safe_load(raw)
except ModuleNotFoundError:
    out = subprocess.check_output(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(rel_path)],
        text=True,
    )
    data = json.loads(out)

perms = data["jobs"]["release"]["permissions"]
if perms.get("actions") != "read":
    sys.exit(f"release.yml must keep actions: read (got {perms.get('actions')!r})")
if perms.get("pull-requests") != "read":
    sys.exit(f"release.yml must set pull-requests: read (got {perms.get('pull-requests')!r})")
if "deploy/core-ci-green.sh" not in raw:
    sys.exit("release.yml does not invoke deploy/core-ci-green.sh")
if "deploy/verify-working-docs-backstop.py" not in raw:
    sys.exit("release.yml does not invoke deploy/verify-working-docs-backstop.py")
if "CI_PROVENANCE_FILE" not in raw:
    sys.exit("release.yml does not pass CI_PROVENANCE_FILE to deploy/release.sh")

# Verify promote.yml's sidecar regex still finds exactly 1 match when Verified CI runs is present.
want_image = "ghcr.io/galderwood/hogman-sidecar"
want_tag = "v2026.12.13-aaaaaaa"
sample_body = (
    "Release `2026.12.13-aaaaaaa` from commit `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`.\n\n"
    "### Sidecar container image (`linux/amd64`, `linux/arm64`)\n"
    f"- `{want_image}:{want_tag}@sha256:{'0'*64}`\n\n"
    "### Verified CI runs\n"
    "- `build.yml`: `main` — run `1001` (attempt `1`): https://github.com/galderwood/hogman/actions/runs/1001\n"
    "- `e2e.yml`: `pr-reuse #46` (head `bbbbbbb`) — run `1010` (attempt `1`): https://github.com/galderwood/hogman/actions/runs/1010\n"
    "- `vuln.yml`: `pr-reuse #46` (head `bbbbbbb`) — run `2010` (attempt `1`): https://github.com/galderwood/hogman/actions/runs/2010\n"
    "- `security.yml`: `pr-reuse #46` (head `bbbbbbb`) — run `3010` (attempt `1`): https://github.com/galderwood/hogman/actions/runs/3010\n"
)
pat = re.compile(re.escape(want_image) + r":" + re.escape(want_tag) + r"@(sha256:[0-9a-f]{64})")
matches = sorted(set(pat.findall(sample_body)))
if len(matches) != 1:
    sys.exit(f"promote.yml sidecar regex expected 1 match, got {len(matches)}")
PY
then
  pass "release.yml permissions/wiring, check-workflows.py, and promote.yml body compatibility"
else
  fail "release.yml invariants / check-workflows.py / promote.yml compatibility failed"
fi

# 17. End-to-end execution of release.yml 'Choose and check the commit' step (offline mock gh).
if python3 -IB - "$REPO_DIR" "$TMP" <<'PY'
import datetime, json, os, subprocess, sys
from pathlib import Path

repo_dir = Path(sys.argv[1])
tmp = Path(sys.argv[2])
rel_path = repo_dir / ".github/workflows/release.yml"
try:
    import yaml  # type: ignore
    data = yaml.safe_load(rel_path.read_text(encoding="utf-8"))
except ModuleNotFoundError:
    out = subprocess.check_output(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(rel_path)],
        text=True,
    )
    data = json.loads(out)

pick_script = None
for step in data["jobs"]["release"]["steps"]:
    if step.get("id") == "pick":
        pick_script = step["run"]
        break
assert pick_script, "missing pick step in release.yml"

# Build a tiny local git repo with origin/main pointing at a real commit SHA.
git_repo = tmp / "rel-e2e-repo"
git_repo.mkdir()
def git(*a):
    return subprocess.check_output(["git", "-C", str(git_repo), *a], text=True, stderr=subprocess.DEVNULL).strip()
git("init")
git("config", "user.name", "test")
git("config", "user.email", "test@example.com")
(git_repo / "README.md").write_text("hi\n", encoding="utf-8")
(git_repo / "deploy").mkdir()
os.symlink(str(repo_dir / "deploy/core-ci-green.sh"), str(git_repo / "deploy/core-ci-green.sh"))
os.symlink(str(repo_dir / "deploy/verify-working-docs-backstop.py"), str(git_repo / "deploy/verify-working-docs-backstop.py"))
os.symlink(str(repo_dir / "deploy/working-docs-bypass.json"), str(git_repo / "deploy/working-docs-bypass.json"))
git("add", "README.md")
git("commit", "-m", "init")
prev_rel_sha = git("rev-parse", "HEAD")
prev_rel_tag = "v2026.12.01-0000001"
git("tag", prev_rel_tag, prev_rel_sha)
(git_repo / "README.md").write_text("hi v2\n", encoding="utf-8")
git("add", "README.md")
git("commit", "-m", "release candidate")
rel_sha = git("rev-parse", "HEAD")
rel_tree = git("rev-parse", f"{rel_sha}^{{tree}}")
git("update-ref", "refs/remotes/origin/main", rel_sha)

pr_head_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

mock_bin = tmp / "rel-mock-bin"
mock_bin.mkdir()
mock_gh = mock_bin / "gh"
mock_gh.write_text(f"""#!/usr/bin/env python3
import json, os, sys
REPO = "galderwood/hogman"
PREV_REL_SHA = {prev_rel_sha!r}
PREV_REL_TAG = {prev_rel_tag!r}
REL_SHA = {rel_sha!r}
REL_TREE = {rel_tree!r}
PR_SHA = {pr_head_sha!r}
NOW_ISO = {now_iso!r}
MODE = os.environ["REL_MOCK_MODE"]
REQ = {{
    "build.yml": ["compile (join tool, registrar)"],
    "e2e.yml": [
        "changes", "quick checks (zsh, changelog, browser-ext)", "public-certificate pen compose",
        "go unit & fuzz (-race)", "windows client (go test)", "docker image builds",
        "prebuild e2e binaries", "pen core (core/test/run.sh)", "pen ACME (core/test/acme-pebble.sh)",
        "pen sidecar (core/test/sidecar-check.sh)", "pen (core/test/run.sh)",
    ],
    "vuln.yml": ["changes", "govulncheck (core/join)", "govulncheck (core/registrar)"],
    "security.yml": ["changes", "staticcheck (core/join)", "staticcheck (core/registrar)", "zizmor (workflows)"],
}}
args = sys.argv[1:]
if args[:2] == ["release", "view"]:
    sys.exit(1)  # tag does not exist yet
assert args[0] == "api", f"unexpected gh: {{args}}"
ep = args[2] if args[1] == "--paginate" else args[1]
path_part, _, q = ep.partition("?")
def emit(x):
    print(json.dumps(x))
    sys.exit(0)
def run_obj(rid, wf, sha, ev, br):
    return {{
        "id": rid, "run_attempt": 1, "path": f".github/workflows/{{wf}}",
        "event": ev, "head_branch": br, "head_sha": sha,
        "status": "completed", "conclusion": "success",
        "created_at": NOW_ISO, "run_started_at": NOW_ISO, "updated_at": NOW_ISO,
        "html_url": f"https://github.com/{{REPO}}/actions/runs/{{rid}}",
        "repository": {{"full_name": REPO}},
        "head_repository": {{"full_name": REPO, "fork": False}},
        "pull_requests": [{{"number": 46}}] if ev == "pull_request" else [],
    }}
if path_part == f"repos/{{REPO}}/releases":
    emit([{{
        "tag_name": PREV_REL_TAG,
        "draft": False,
        "prerelease": False,
        "published_at": "2026-12-01T10:00:00Z",
        "target_commitish": PREV_REL_SHA,
        "author": {{"login": "github-actions[bot]", "type": "Bot", "id": 41898282}},
    }}])
if path_part.startswith(f"repos/{{REPO}}/commits/") and not path_part.endswith("/pulls"):
    emit({{"commit": {{"tree": {{"sha": REL_TREE}}}}}})
if path_part == f"repos/{{REPO}}/commits/{{REL_SHA}}/pulls":
    emit([{{
        "number": 46, "state": "closed", "draft": False,
        "merged_at": NOW_ISO, "merge_commit_sha": REL_SHA,
        "base": {{"ref": "main", "repo": {{"full_name": REPO}}}},
        "head": {{"sha": PR_SHA, "ref": "feat/x", "repo": {{"full_name": REPO, "fork": False}}}},
    }}])
if path_part == f"repos/{{REPO}}/pulls/46":
    emit({{
        "number": 46, "state": "closed", "draft": False, "merged": True,
        "merged_at": NOW_ISO, "merge_commit_sha": REL_SHA,
        "base": {{"ref": "main", "repo": {{"full_name": REPO}}}},
        "head": {{"sha": PR_SHA, "ref": "feat/x", "repo": {{"full_name": REPO, "fork": False}}}},
        "merged_by": {{"login": "maintainer", "type": "User", "id": 1001}},
    }})
if path_part.startswith(f"repos/{{REPO}}/actions/workflows/") and path_part.endswith("/runs"):
    wf = path_part.split("/")[-2]
    if wf == "build.yml":
        if MODE == "build-pr-only":
            emit({{"total_count": 1, "workflow_runs": [run_obj(9001, "build.yml", REL_SHA, "pull_request", "feat/x")]}})
        emit({{"total_count": 1, "workflow_runs": [run_obj(9001, "build.yml", REL_SHA, "workflow_dispatch", "main")]}})
    if f"head_sha={{REL_SHA}}" in q:
        emit({{"total_count": 0, "workflow_runs": []}})
    rid = {{"e2e.yml": 9010, "vuln.yml": 9020, "security.yml": 9030}}[wf]
    emit({{"total_count": 1, "workflow_runs": [run_obj(rid, wf, PR_SHA, "pull_request", "feat/x")]}})
if path_part.startswith(f"repos/{{REPO}}/actions/runs/") and "/attempts/" not in path_part:
    rid = int(path_part.rsplit("/", 1)[-1])
    wf = {{9001: "build.yml", 9010: "e2e.yml", 9020: "vuln.yml", 9030: "security.yml"}}[rid]
    if wf == "build.yml":
        emit(run_obj(rid, wf, REL_SHA, "workflow_dispatch", "main"))
    emit(run_obj(rid, wf, PR_SHA, "pull_request", "feat/x"))
if "/attempts/" in path_part and path_part.endswith("/jobs"):
    rid = int(path_part.split("/")[-4])
    wf = {{9001: "build.yml", 9010: "e2e.yml", 9020: "vuln.yml", 9030: "security.yml"}}[rid]
    jobs = [{{"id": rid*10+i, "run_id": rid, "run_attempt": 1, "name": n, "status": "completed", "conclusion": "success", "started_at": NOW_ISO, "completed_at": NOW_ISO}} for i, n in enumerate(REQ[wf], 1)]
    emit({{"total_count": len(jobs), "jobs": jobs}})
sys.exit(1)
""", encoding="utf-8")
os.chmod(mock_gh, 0o755)

def run_pick(mode: str):
    rtemp = tmp / f"rtemp-{mode}"
    rtemp.mkdir()
    gh_out = rtemp / "gh_output.txt"
    gh_sum = rtemp / "gh_summary.md"
    gh_out.write_text("", encoding="utf-8")
    gh_sum.write_text("", encoding="utf-8")
    env = os.environ.copy()
    env["PATH"] = f"{mock_bin}:{env['PATH']}"
    env["REL_MOCK_MODE"] = mode
    env["GITHUB_REPOSITORY"] = "galderwood/hogman"
    env["REPO_OWNER"] = "galderwood"
    env["GITHUB_SHA"] = rel_sha
    env["COMMIT_INPUT"] = ""
    env["RUNNER_TEMP"] = str(rtemp)
    env["GITHUB_OUTPUT"] = str(gh_out)
    env["GITHUB_STEP_SUMMARY"] = str(gh_sum)
    proc = subprocess.run(["bash", "-c", pick_script], cwd=str(git_repo), env=env, capture_output=True, text=True)
    return proc, rtemp, gh_out, gh_sum

# Pass case: build.yml on main + e2e/vuln/security via PR-CI reuse.
proc, rtemp, gh_out, gh_sum = run_pick("pass")
if proc.returncode != 0:
    sys.stderr.write(f"release.yml pick failed unexpectedly (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}\n")
    sys.exit(1)
prov = (rtemp / "ci-provenance.md").read_text(encoding="utf-8")
summ = gh_sum.read_text(encoding="utf-8")
for want in ("`build.yml`: `main` — run `9001`", "`e2e.yml`: `pr-reuse #46`", "`vuln.yml`: `pr-reuse #46`", "`security.yml`: `pr-reuse #46`"):
    if want not in prov:
        sys.stderr.write(f"ci-provenance.md missing {want!r}:\n{prov}\n")
        sys.exit(1)
for want in ("| `build.yml` | `main` | `9001` | `1` |", "| `e2e.yml` | `pr-reuse #46` | `9010` | `1` |", "| `vuln.yml` | `pr-reuse #46` | `9020` | `1` |", "| `security.yml` | `pr-reuse #46` | `9030` | `1` |"):
    if want not in summ:
        sys.stderr.write(f"GITHUB_STEP_SUMMARY missing {want!r}:\n{summ}\n")
        sys.exit(1)

# Fail case: build.yml only ran as pull_request -> MUST fail closed and instruct main dispatch!
proc2, _, _, summ2 = run_pick("build-pr-only")
if proc2.returncode == 0:
    sys.stderr.write("release.yml pick unexpectedly passed when build.yml was pull_request only\n")
    sys.exit(1)
if "gh workflow run build.yml -R galderwood/hogman --ref main" not in proc2.stderr:
    sys.stderr.write(f"release.yml failure missing dispatch instruction:\n{proc2.stderr}\n")
    sys.exit(1)
if "| `build.yml` | `NOT GREEN` |" not in summ2.read_text(encoding="utf-8"):
    sys.stderr.write(f"GITHUB_STEP_SUMMARY missing build.yml NOT GREEN row:\n{summ2.read_text(encoding='utf-8')}\n")
    sys.exit(1)
PY
then
  pass "release.yml 'Choose and check the commit' end-to-end gate, summary & ci-provenance.md"
else
  fail "release.yml 'Choose and check the commit' end-to-end test failed"
fi

# 18. Security audit workflow supply-chain guardrails (HGA-015, HGA-046, HGA-048, L-14).
if python3 -IB - "$REPO_DIR" <<'PY'
import json, subprocess, sys
from pathlib import Path

repo_dir = Path(sys.argv[1])
wf_dir = repo_dir / ".github/workflows"

def load_yaml(path: Path) -> dict:
    try:
        import yaml  # type: ignore
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except ModuleNotFoundError:
        out = subprocess.check_output(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(path)],
            text=True,
        )
        return json.loads(out)

def get_on_block(data: dict) -> dict:
    return data.get("on") or data.get(True) or data.get("true") or {}

# HGA-015: build.yml bins job must not mint attestations on PR or non-main branches.
build_raw = (wf_dir / "build.yml").read_text(encoding="utf-8")
build_yaml = load_yaml(wf_dir / "build.yml")
build_on = get_on_block(build_yaml)
if build_on.get("pull_request", {}).get("branches") != ["main"]:
    sys.exit("build.yml pull_request trigger must pin branches: [main]")
bins_if = str(build_yaml["jobs"]["bins"].get("if", ""))
if "github.event_name != 'pull_request'" not in bins_if or "github.ref == 'refs/heads/main'" not in bins_if:
    sys.exit(f"build.yml bins job must gate on non-PR refs/heads/main (got {bins_if!r})")
if "--source-ref refs/heads/main" not in build_raw or "--deny-self-hosted-runners" not in build_raw:
    sys.exit("build.yml verification docs must include --source-ref refs/heads/main and --deny-self-hosted-runners")

# HGA-046: e2e/vuln/security pull_request triggers pin branches: [main].
for wf in ("e2e.yml", "vuln.yml", "security.yml"):
    data = load_yaml(wf_dir / wf)
    on_block = get_on_block(data)
    if on_block.get("pull_request", {}).get("branches") != ["main"]:
        sys.exit(f"{wf} pull_request trigger must pin branches: [main]")

# L-14: security.yml and vuln.yml fail closed on draft PRs; zizmor binary is SHA-256 pinned.
sec_raw = (wf_dir / "security.yml").read_text(encoding="utf-8")
sec_yaml = load_yaml(wf_dir / "security.yml")
if "pipx run" in sec_raw:
    sys.exit("security.yml must not download zizmor via unpinned pipx run")
if "sha256sum -c -" not in sec_raw or "zizmor_sha256=" not in sec_raw:
    sys.exit("security.yml must verify zizmor tarball against pinned SHA-256")
zizmor_steps = sec_yaml["jobs"]["zizmor"]["steps"]
if not any(s.get("name") == "Fail closed on draft pull requests" for s in zizmor_steps):
    sys.exit("security.yml zizmor job missing draft-PR fail-closed guard")

vuln_yaml = load_yaml(wf_dir / "vuln.yml")
vuln_steps = vuln_yaml["jobs"]["govulncheck-join"]["steps"]
if not any(s.get("name") == "Fail closed on draft pull requests" for s in vuln_steps):
    sys.exit("vuln.yml govulncheck-join job missing draft-PR fail-closed guard")

# HGA-015 & HGA-048: release.yml exports build_id & attests SHA256SUMS/latest; promote.yml binds subject[].name, target_commit, and --version.
rel_raw = (wf_dir / "release.yml").read_text(encoding="utf-8")
for needle in ('echo "build_id=$build_id"', "BUILD_RUN_ID:", "SHA256SUMS", "latest", '--source-ref "refs/heads/main"', "deploy/verify-working-docs-backstop.py"):
    if needle not in rel_raw:
        sys.exit(f"release.yml missing required guardrail {needle!r}")

prom_raw = (wf_dir / "promote.yml").read_text(encoding="utf-8")
for needle in (
    "fetch-depth: 0",
    "merge-base --is-ancestor",
    "verify_subject_binding",
    "hogman-Linux-x86_64\" --version",
    "docker run --rm",
    "--source-ref \"refs/heads/main\"",
    "--expect-version",
    "cand_serial",
):
    if needle not in prom_raw:
        sys.exit(f"promote.yml missing required guardrail {needle!r}")
PY
then
  pass "Supply-chain workflow guardrails (HGA-015, HGA-046, HGA-048, L-14)"
else
  fail "Supply-chain workflow guardrails failed"
fi

# 19. promote.yml governance sign-off guard invariants & fail-closed validation.
promote_guard_check() {
  local mode="$1" label="$2"
  if python3 -IB - "$REPO_DIR/.github/workflows/promote.yml" "$TMP" "$mode" <<'PY'
import json, os, re, subprocess, sys
from pathlib import Path

promote_path = Path(sys.argv[1])
tmp = Path(sys.argv[2])
mode = sys.argv[3]

raw = promote_path.read_text(encoding="utf-8")
try:
    import yaml  # type: ignore
    data = yaml.safe_load(raw)
except ModuleNotFoundError:
    out = subprocess.check_output(
        ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.safe_load(File.read(ARGV[0]), aliases: true))", str(promote_path)],
        text=True,
    )
    data = json.loads(out)

on_block = data.get("on")
if on_block is None:
    on_block = data.get(True)
if on_block is None:
    on_block = data.get("true")
assert isinstance(on_block, dict), f"promote.yml missing 'on' mapping: keys={list(data.keys())}"

job = data["jobs"]["promote"]
steps = job["steps"]
gov_idx = None
gov_step = None
for idx, step in enumerate(steps):
    if isinstance(step, dict) and step.get("id") == "governance":
        gov_idx = idx
        gov_step = step
        break
assert gov_step is not None and isinstance(gov_step.get("run"), str), "promote.yml missing governance step"

if mode == "invariants":
    inputs = on_block.get("workflow_dispatch", {}).get("inputs", {})
    for field in ("tag", "decision_ref", "staging_signoff_ref"):
        spec = inputs.get(field)
        if not isinstance(spec, dict):
            sys.exit(f"promote.yml missing workflow_dispatch input {field!r}")
        if spec.get("required") is not True:
            sys.exit(f"promote.yml input {field!r} must have required: true (got {spec.get('required')!r})")
        if spec.get("type") != "string":
            sys.exit(f"promote.yml input {field!r} must have type: string (got {spec.get('type')!r})")
        if not isinstance(spec.get("description"), str) or not spec["description"].strip():
            sys.exit(f"promote.yml input {field!r} missing description")
        if field in ("decision_ref", "staging_signoff_ref") and "default" in spec:
            sys.exit(f"promote.yml input {field!r} must not define a default value")

    if data.get("permissions") != {"contents": "read"}:
        sys.exit(f"promote.yml top-level permissions changed unexpectedly: {data.get('permissions')!r}")
    want_job_perms = {"contents": "write", "attestations": "read", "packages": "write"}
    if job.get("permissions") != want_job_perms:
        sys.exit(f"promote.yml job permissions changed unexpectedly: {job.get('permissions')!r}")
    if job.get("environment") != "release":
        sys.exit(f"promote.yml environment must remain 'release' (got {job.get('environment')!r})")
    if job.get("if") != "github.ref == 'refs/heads/main'":
        sys.exit(f"promote.yml branch guard changed unexpectedly: {job.get('if')!r}")

    if gov_idx != 0:
        sys.exit(f"promote.yml governance step must be the first step (got index {gov_idx})")
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        run_s = step.get("run")
        if isinstance(run_s, str):
            if re.search(r"\$\{\{\s*inputs\.", run_s):
                sys.exit(f"promote.yml step #{idx} interpolates inputs.* inline in run script")
            if ("gh release edit" in run_s or "imagetools create" in run_s) and idx <= gov_idx:
                sys.exit(f"promote.yml mutation step #{idx} runs before governance validation")
        if step.get("id") == "verify" and idx <= gov_idx:
            sys.exit("promote.yml verify step runs before governance validation")

    job_env = job.get("env") or {}
    gov_env = gov_step.get("env") or {}
    if job_env.get("TAG_INPUT") != "${{ inputs.tag }}":
        sys.exit(f"promote.yml job env TAG_INPUT mismatch: {job_env.get('TAG_INPUT')!r}")
    if gov_env.get("DECISION_REF") != "${{ inputs.decision_ref }}":
        sys.exit(f"promote.yml governance env DECISION_REF mismatch: {gov_env.get('DECISION_REF')!r}")
    if gov_env.get("STAGING_SIGNOFF_REF") != "${{ inputs.staging_signoff_ref }}":
        sys.exit(f"promote.yml governance env STAGING_SIGNOFF_REF mismatch: {gov_env.get('STAGING_SIGNOFF_REF')!r}")
    sys.exit(0)

gov_script = gov_step["run"]

def run_gov(tag, decision_ref, staging_ref, case_idx):
    summ = tmp / f"promote-gov-{mode}-{case_idx}.md"
    summ.write_text("", encoding="utf-8")
    env = os.environ.copy()
    for k in ("TAG_INPUT", "DECISION_REF", "STAGING_SIGNOFF_REF"):
        env.pop(k, None)
    if tag is not None:
        env["TAG_INPUT"] = tag
    if decision_ref is not None:
        env["DECISION_REF"] = decision_ref
    if staging_ref is not None:
        env["STAGING_SIGNOFF_REF"] = staging_ref
    env["GITHUB_STEP_SUMMARY"] = str(summ)
    proc = subprocess.run(["bash", "-c", gov_script], env=env, capture_output=True, text=True)
    return proc, summ.read_text(encoding="utf-8")

VALID_TAG = "v2026.12.13-be5a59a"

if mode == "valid":
    cases = [
        (VALID_TAG, "D-90", "#4064"),
        ("v2026.01.01-0123456", "D-1", "#1"),
    ]
    for i, (tag, dref, sref) in enumerate(cases):
        proc, summary = run_gov(tag, dref, sref, i)
        if proc.returncode != 0:
            sys.exit(f"valid case {(tag, dref, sref)} failed (rc={proc.returncode}): {proc.stderr}")
        for want in (
            "### Promotion governance",
            f"| `tag` | `{tag}` |",
            f"| `decision_ref` | `{dref}` |",
            f"| `staging_signoff_ref` | `{sref}` |",
        ):
            if want not in summary:
                sys.exit(f"GITHUB_STEP_SUMMARY missing {want!r} for valid case:\n{summary}")
elif mode == "bad-decision":
    bad_vals = [
        None,
        "",
        "D-0",
        "D-01",
        "D-",
        "d-90",
        "I-125",
        "none",
        "bypass",
        "D-90; rm -rf",
        "D-90\nfoo",
        "D-90\n",
        " D-90",
        "D-90 ",
    ]
    for i, val in enumerate(bad_vals):
        proc, summary = run_gov(VALID_TAG, val, "#4064", i)
        if proc.returncode == 0:
            sys.exit(f"invalid decision_ref {val!r} unexpectedly passed")
        if "invalid decision_ref" not in proc.stderr:
            sys.exit(f"invalid decision_ref {val!r} missing clear stderr error: {proc.stderr!r}")
        if summary != "":
            sys.exit(f"invalid decision_ref {val!r} unexpectedly wrote summary: {summary!r}")
elif mode == "bad-staging":
    bad_vals = [
        None,
        "",
        "#0",
        "#01",
        "#",
        "4064",
        "abc",
        "none",
        "bypass",
        "#4064; rm -rf",
        "#4064\nfoo",
        "#4064\n",
        " #4064",
        "#4064 ",
    ]
    for i, val in enumerate(bad_vals):
        proc, summary = run_gov(VALID_TAG, "D-90", val, i)
        if proc.returncode == 0:
            sys.exit(f"invalid staging_signoff_ref {val!r} unexpectedly passed")
        if "invalid staging_signoff_ref" not in proc.stderr:
            sys.exit(f"invalid staging_signoff_ref {val!r} missing clear stderr error: {proc.stderr!r}")
        if summary != "":
            sys.exit(f"invalid staging_signoff_ref {val!r} unexpectedly wrote summary: {summary!r}")
elif mode == "bad-tag":
    bad_vals = [
        None,
        "",
        "newest",
        "v2026.12.13-be5a59a; rm -rf",
        "v2026.12.13-be5a59a\n## spoof",
        "v2026.12.13-GGGGGGG",
    ]
    for i, val in enumerate(bad_vals):
        proc, summary = run_gov(val, "D-90", "#4064", i)
        if proc.returncode == 0:
            sys.exit(f"invalid tag {val!r} unexpectedly passed")
        if "invalid core prerelease tag" not in proc.stderr:
            sys.exit(f"invalid tag {val!r} missing clear stderr error: {proc.stderr!r}")
        if summary != "":
            sys.exit(f"invalid tag {val!r} unexpectedly wrote summary: {summary!r}")
else:
    sys.exit(f"unknown mode: {mode}")
PY
  then
    pass "$label"
  else
    fail "$label"
  fi
}

promote_guard_check "invariants" "promote.yml governance inputs (required string), permissions, ordering & env hygiene"
promote_guard_check "valid" "promote.yml governance step accepts valid refs (D-90/#4064, D-1/#1) & writes summary"
promote_guard_check "bad-decision" "promote.yml governance step fails closed on invalid/missing decision_ref (14 cases)"
promote_guard_check "bad-staging" "promote.yml governance step fails closed on invalid/missing staging_signoff_ref (14 cases)"
promote_guard_check "bad-tag" "promote.yml governance step fails closed on invalid/missing tag (6 cases)"

echo ""
echo "Summary: ${PASS_COUNT} passed, ${FAIL_COUNT} failed"
[ "$FAIL_COUNT" -eq 0 ] || exit 1
echo "PASS: core-ci-green.sh tests OK (${PASS_COUNT}/${PASS_COUNT})"
