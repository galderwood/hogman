#!/usr/bin/env bash
# Verify that a core workflow (e2e.yml, vuln.yml, or security.yml) is green for
# a commit on main, either via a fresh direct main run on that exact SHA or via
# fail-closed PR-CI reuse from the merged pull request that produced it (D-89).
#
# Guardrails (all fail closed):
#   - Only e2e.yml, vuln.yml, and security.yml are accepted. build.yml is
#     strictly dispatch-only on main and is always refused (exit 2).
#   - Max age bounds (measured against the oldest present run timestamp among
#     created_at, run_started_at, updated_at, and against each required job's
#     started_at/completed_at when present):
#       * vuln.yml:                 <= 86400s  (24 hours)
#       * e2e.yml / security.yml:   <= 259200s (72 hours)
#   - Check 1 (direct main run on RELEASE_SHA):
#       * Matches exact repo, exact workflow path (.github/workflows/<wf>),
#         head_sha == RELEASE_SHA, head_branch == main, and event in
#         (push, workflow_dispatch, schedule).
#       * Selects ONLY the latest run and verifies live latest run_attempt via
#         /actions/runs/{id}. If a direct main run exists on RELEASE_SHA and
#         its latest run/attempt failed, is incomplete, is stale, or has any
#         missing/non-success required job, fails closed immediately without
#         falling back to PR reuse.
#   - Check 2 (verified PR-CI reuse, only when no direct main run exists):
#       * Exactly one PR from /commits/{sha}/pulls matches
#         merge_commit_sha == RELEASE_SHA, merged_at != null, state == closed,
#         base.ref == main, base.repo.full_name == repo.
#       * Same-repo, no forks: head.repo != null, head.repo.full_name == repo,
#         head.repo.fork == false.
#       * Exact git tree equality: release commit tree SHA == PR head commit
#         tree SHA (both valid 40-char lowercase hex SHAs).
#       * Queries pull_request runs on pr.head.sha matching exact repo, exact
#         workflow path, event == pull_request (never pull_request_target),
#         and non-fork head_repository when present.
#       * Selects ONLY the latest run, verifies live latest run_attempt via
#         /actions/runs/{id}, status == completed, conclusion == success, and
#         freshness within max age.
#       * Paginates /actions/runs/{id}/attempts/{attempt}/jobs and verifies:
#           1. EVERY known required job for the workflow is present, and
#           2. EVERY job in the attempt has status == completed, conclusion ==
#              success, matching run_id/attempt, and fresh timestamps, EXCEPT
#              an explicit narrow advisory allowlist (gosec in security.yml;
#              empty for e2e.yml and vuln.yml). Any other skipped/neutral/
#              cancelled/failed job — including newly added future jobs — fails
#              closed on BOTH main and PR-reuse checks.
#
# Structured output (stdout):
#   reused:      true when an existing verified run satisfies the gate (exit 0,
#                source is "main" or "pr-reuse"); false otherwise (exit 1,
#                source is "none").
#   source:      "main" | "pr-reuse" | "none"
#   pr_number:   merged PR number (null / empty for main or none)
#   pr_head_sha: merged PR head commit SHA (empty for main or none)
#   run_id:      verified GitHub Actions run ID (null / empty for none)
#   run_attempt: verified GitHub Actions run attempt (null / empty for none)
#   run_url:     verified GitHub Actions run URL (empty for none)
#   reason:      concise machine/human explanation of accept or reject decision
#
# Exit codes:
#   0  verified green (existing main run or verified PR-CI reuse)
#   1  not green (dispatch a fresh main run for this workflow)
#   2  usage error, refused workflow (e.g. build.yml), or GitHub API / parse error
#
# Usage:
#   deploy/core-ci-green.sh [--repo owner/repo] --sha <40hex> \
#     --workflow <e2e.yml|vuln.yml|security.yml> [--now <epoch>] \
#     [--format <json|github-output|kv>]
#   deploy/core-ci-green.sh --list-required-jobs <e2e.yml|vuln.yml|security.yml>
#   deploy/core-ci-green.sh --list-advisory-jobs <e2e.yml|vuln.yml|security.yml>
set -euo pipefail

REPO="galderwood/hogman"
SHA=""
WORKFLOW=""
NOW_EPOCH=""
FORMAT="json"
LIST_JOBS_WF=""
LIST_ADVISORY_WF=""

usage() {
  cat >&2 <<'EOF'
usage: deploy/core-ci-green.sh [--repo owner/repo] --sha <40hex> --workflow <e2e.yml|vuln.yml|security.yml> [--now <epoch>] [--format <json|github-output|kv>]
       deploy/core-ci-green.sh --list-required-jobs <e2e.yml|vuln.yml|security.yml>
       deploy/core-ci-green.sh --list-advisory-jobs <e2e.yml|vuln.yml|security.yml>
EOF
}

die_err() {
  echo "core-ci-green: $*" >&2
  exit 2
}

required_jobs_for() {
  case "$1" in
    e2e.yml)
      cat <<'EOF'
changes
quick checks (zsh, changelog, browser-ext)
public-certificate pen compose
go unit & fuzz (-race)
windows client (go test)
docker image builds
prebuild e2e binaries
pen core (core/test/run.sh)
pen ACME (core/test/acme-pebble.sh)
pen sidecar (core/test/sidecar-check.sh)
pen (core/test/run.sh)
EOF
      ;;
    vuln.yml)
      cat <<'EOF'
changes
govulncheck (core/join)
govulncheck (core/registrar)
EOF
      ;;
    security.yml)
      cat <<'EOF'
changes
staticcheck (core/join)
staticcheck (core/registrar)
zizmor (workflows)
EOF
      ;;
    build.yml)
      die_err "build.yml is strictly dispatch-only on main and cannot be checked/reused via core-ci-green.sh"
      ;;
    *)
      die_err "unsupported workflow '$1' (allowed: e2e.yml, vuln.yml, security.yml)"
      ;;
  esac
}

advisory_jobs_for() {
  case "$1" in
    e2e.yml|vuln.yml)
      # Empty: zero non-success jobs are allowed in e2e.yml or vuln.yml.
      ;;
    security.yml)
      cat <<'EOF'
gosec (advisory, core/join)
gosec (advisory, core/registrar)
EOF
      ;;
    build.yml)
      die_err "build.yml is strictly dispatch-only on main and cannot be checked/reused via core-ci-green.sh"
      ;;
    *)
      die_err "unsupported workflow '$1' (allowed: e2e.yml, vuln.yml, security.yml)"
      ;;
  esac
}

max_age_for() {
  case "$1" in
    vuln.yml)
      printf '86400'
      ;;
    e2e.yml|security.yml)
      printf '259200'
      ;;
    *)
      die_err "unsupported workflow '$1'"
      ;;
  esac
}

while [ $# -gt 0 ]; do
  case "$1" in
    --repo)
      [ $# -ge 2 ] || die_err "--repo requires a value"
      REPO="$2"
      shift 2
      ;;
    --sha)
      [ $# -ge 2 ] || die_err "--sha requires a 40-char lowercase hex SHA"
      SHA="$2"
      shift 2
      ;;
    --workflow)
      [ $# -ge 2 ] || die_err "--workflow requires a value"
      WORKFLOW="$2"
      shift 2
      ;;
    --now)
      [ $# -ge 2 ] || die_err "--now requires an integer epoch timestamp"
      NOW_EPOCH="$2"
      shift 2
      ;;
    --format)
      [ $# -ge 2 ] || die_err "--format requires json, github-output, or kv"
      FORMAT="$2"
      shift 2
      ;;
    --list-required-jobs)
      [ $# -ge 2 ] || die_err "--list-required-jobs requires a workflow name"
      LIST_JOBS_WF="$2"
      shift 2
      ;;
    --list-advisory-jobs)
      [ $# -ge 2 ] || die_err "--list-advisory-jobs requires a workflow name"
      LIST_ADVISORY_WF="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die_err "unknown argument: $1"
      ;;
  esac
done

if [ -n "$LIST_JOBS_WF" ]; then
  required_jobs_for "$LIST_JOBS_WF"
  exit 0
fi

if [ -n "$LIST_ADVISORY_WF" ]; then
  advisory_jobs_for "$LIST_ADVISORY_WF"
  exit 0
fi

[ -n "$SHA" ] || { usage; die_err "missing required --sha"; }
[ -n "$WORKFLOW" ] || { usage; die_err "missing required --workflow"; }

[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die_err "invalid --repo: $REPO"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || die_err "--sha must be a 40-char lowercase hex SHA: $SHA"

case "$FORMAT" in
  json|github-output|kv) ;;
  *) die_err "invalid --format '$FORMAT' (expected json, github-output, or kv)" ;;
esac

if [ -z "$NOW_EPOCH" ]; then
  NOW_EPOCH="$(date -u +%s)"
fi
[[ "$NOW_EPOCH" =~ ^[1-9][0-9]*$ ]] || die_err "--now must be a positive integer epoch timestamp: $NOW_EPOCH"

# Validate workflow allowlist immediately (refuses build.yml / unknown workflows with exit 2).
REQUIRED_JOBS_TEXT="$(required_jobs_for "$WORKFLOW")"
ADVISORY_JOBS_TEXT="$(advisory_jobs_for "$WORKFLOW")"
MAX_AGE="$(max_age_for "$WORKFLOW")"
WF_PATH=".github/workflows/${WORKFLOW}"

GH="${GH_BIN:-gh}"
command -v "$GH" >/dev/null 2>&1 || die_err "missing required tool: $GH"
command -v jq >/dev/null 2>&1 || die_err "missing required tool: jq"

REQUIRED_JOBS_JSON="$(jq -R 'select(length > 0)' <<<"$REQUIRED_JOBS_TEXT" | jq -s .)"
if [ -n "$ADVISORY_JOBS_TEXT" ]; then
  ADVISORY_JOBS_JSON="$(jq -R 'select(length > 0)' <<<"$ADVISORY_JOBS_TEXT" | jq -s .)"
else
  ADVISORY_JOBS_JSON="[]"
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM

emit_result() {
  local reused="$1" source="$2" pr_number="$3" pr_head_sha="$4" run_id="$5" run_attempt="$6" run_url="$7" reason="$8"
  local clean_reason
  clean_reason="$(printf '%s' "$reason" | tr '\r\n' '  ')"
  if [ "$FORMAT" = "json" ]; then
    jq -n \
      --arg workflow "$WORKFLOW" \
      --arg repo "$REPO" \
      --arg sha "$SHA" \
      --argjson reused "$reused" \
      --arg source "$source" \
      --arg pr_number "$pr_number" \
      --arg pr_head_sha "$pr_head_sha" \
      --arg run_id "$run_id" \
      --arg run_attempt "$run_attempt" \
      --arg run_url "$run_url" \
      --arg reason "$clean_reason" \
      '{
        workflow: $workflow,
        repo: $repo,
        sha: $sha,
        reused: $reused,
        source: $source,
        pr_number: (if $pr_number == "" then null else ($pr_number | tonumber) end),
        pr_head_sha: $pr_head_sha,
        run_id: (if $run_id == "" then null else ($run_id | tonumber) end),
        run_attempt: (if $run_attempt == "" then null else ($run_attempt | tonumber) end),
        run_url: $run_url,
        reason: $reason
      }'
  else
    printf 'reused=%s\n' "$reused"
    printf 'source=%s\n' "$source"
    printf 'pr_number=%s\n' "$pr_number"
    printf 'pr_head_sha=%s\n' "$pr_head_sha"
    printf 'run_id=%s\n' "$run_id"
    printf 'run_attempt=%s\n' "$run_attempt"
    printf 'run_url=%s\n' "$run_url"
    printf 'reason=%s\n' "$clean_reason"
  fi
}

fail_not_green() {
  local reason="$1"
  emit_result false "none" "" "" "" "" "" "$reason"
  echo "core-ci-green: $WORKFLOW @ ${SHA:0:7}: NOT GREEN ($reason)" >&2
  exit 1
}

gh_api_get() {
  local endpoint="$1" paginate="${2:-0}" out_file="$3" err_file="$WORK_DIR/gh.err"
  : > "$err_file"
  if [ "$paginate" -eq 1 ]; then
    if ! "$GH" api --paginate "$endpoint" >"$out_file" 2>"$err_file"; then
      die_err "gh api --paginate ${endpoint} failed: $(tr '\r\n' '  ' < "$err_file")"
    fi
  else
    if ! "$GH" api "$endpoint" >"$out_file" 2>"$err_file"; then
      die_err "gh api ${endpoint} failed: $(tr '\r\n' '  ' < "$err_file")"
    fi
  fi
  [ -s "$out_file" ] || die_err "empty response from gh api ${endpoint}"
}

fetch_workflow_runs() {
  local commit="$1" raw_file="$WORK_DIR/runs.raw" out_file="$WORK_DIR/runs.json"
  gh_api_get "repos/${REPO}/actions/workflows/${WORKFLOW}/runs?head_sha=${commit}&per_page=100" 1 "$raw_file"
  if ! jq -s '[ .[] | (if (type == "object" and (.workflow_runs | type == "array")) then .workflow_runs[] else error("malformed workflow_runs payload") end) ]' \
    "$raw_file" >"$out_file" 2>"$WORK_DIR/jq.err"; then
    die_err "failed parsing workflow runs for ${WORKFLOW}@${commit}: $(cat "$WORK_DIR/jq.err")"
  fi
  printf '%s' "$out_file"
}

fetch_commit_tree() {
  local commit="$1"
  local raw_file="$WORK_DIR/commit-${commit}.json" tree
  gh_api_get "repos/${REPO}/commits/${commit}" 0 "$raw_file"
  if ! tree="$(jq -r 'if (type == "object" and (.commit | type == "object") and (.commit.tree | type == "object") and (.commit.tree.sha | type == "string")) then .commit.tree.sha else error("missing commit.tree.sha") end' "$raw_file" 2>"$WORK_DIR/jq.err")"; then
    die_err "failed parsing tree SHA for commit ${commit}: $(cat "$WORK_DIR/jq.err")"
  fi
  [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || die_err "commit ${commit} tree SHA is invalid: ${tree}"
  printf '%s' "$tree"
}

# Verify a candidate run's live state (authoritative latest attempt), freshness,
# and paginated attempt jobs. Sets VERIFY_ERR on rejection (returns 1) or
# populates VERIFY_RUN_ID / VERIFY_RUN_ATTEMPT / VERIFY_RUN_URL on pass (returns 0).
VERIFY_ERR=""
VERIFY_RUN_ID=""
VERIFY_RUN_ATTEMPT=""
VERIFY_RUN_URL=""

verify_candidate_run() {
  local mode="$1" target_sha="$2" listed_id="$3" listed_attempt="$4" pr_num="${5:-0}" pr_head_ref="${6:-}"
  VERIFY_ERR=""
  VERIFY_RUN_ID=""
  VERIFY_RUN_ATTEMPT=""
  VERIFY_RUN_URL=""

  [[ "$listed_id" =~ ^[1-9][0-9]*$ ]] || { VERIFY_ERR="invalid run id '$listed_id'"; return 1; }
  [[ "$listed_attempt" =~ ^[1-9][0-9]*$ ]] || { VERIFY_ERR="invalid run_attempt '$listed_attempt'"; return 1; }

  local detail_file="$WORK_DIR/run-${listed_id}.json"
  gh_api_get "repos/${REPO}/actions/runs/${listed_id}" 0 "$detail_file"

  local detail_verdict
  if ! detail_verdict="$(jq -r \
    --arg mode "$mode" \
    --arg repo "$REPO" \
    --arg wf_path "$WF_PATH" \
    --arg target_sha "$target_sha" \
    --arg pr_head_ref "$pr_head_ref" \
    --argjson listed_id "$listed_id" \
    --argjson listed_attempt "$listed_attempt" \
    --argjson pr_num "$pr_num" \
    --argjson now "$NOW_EPOCH" \
    --argjson max_age "$MAX_AGE" \
    '
    def parse_iso:
      if (type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$")) then
        (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
      else
        null
      end;
    if type != "object" then
      "ERR\tmalformed run detail payload"
    elif (.id != $listed_id) then
      "ERR\trun id mismatch"
    elif (.repository == null or .repository.full_name != $repo) then
      "FAIL\trun \(.id) repository mismatch (\(.repository.full_name // "<none>"))"
    elif (.path != $wf_path) then
      "FAIL\trun \(.id) workflow path mismatch (\(.path // "<none>") != \($wf_path))"
    elif (.head_sha != $target_sha) then
      "FAIL\trun \(.id) head_sha mismatch"
    elif ($mode == "main" and .head_branch != "main") then
      "FAIL\trun \(.id) head_branch is \(.head_branch // "<none>"), expected main"
    elif ($mode == "main" and ((.event != "push") and (.event != "workflow_dispatch") and (.event != "schedule"))) then
      "FAIL\trun \(.id) event \(.event // "<none>") is not allowed for direct main check"
    elif ($mode == "pr" and .event != "pull_request") then
      "FAIL\trun \(.id) event \(.event // "<none>") != pull_request"
    elif ($mode == "pr" and .head_branch != $pr_head_ref) then
      "FAIL\trun \(.id) head_branch is \(.head_branch // "<none>"), expected \($pr_head_ref)"
    elif ($mode == "pr" and (.head_repository == null or .head_repository.full_name != $repo or .head_repository.fork != false)) then
      "FAIL\trun \(.id) missing head_repository or originated from fork/external repository (\(.head_repository.full_name // "<none>"))"
    elif ($mode == "pr" and ((.pull_requests | type) != "array" or ((.pull_requests | length) > 0 and (any(.pull_requests[]; .number == $pr_num) | not)))) then
      "FAIL\trun \(.id) pull_requests invalid or do not include PR #\($pr_num)"
    elif ((.run_attempt | type) != "number" or (.run_attempt != (.run_attempt | floor)) or (.run_attempt < 1)) then
      "FAIL\trun \(.id) missing valid integer run_attempt"
    elif (.run_attempt != $listed_attempt) then
      "FAIL\trun \(.id) is not on latest attempt (listed=\($listed_attempt), live=\(.run_attempt))"
    elif (.status != "completed") then
      "FAIL\trun \(.id) attempt \(.run_attempt) is not completed (status=\(.status // "<none>"))"
    elif (.conclusion != "success") then
      "FAIL\trun \(.id) attempt \(.run_attempt) did not succeed (conclusion=\(.conclusion // "<none>"))"
    else
      ([.created_at, .run_started_at, .updated_at] | map(select(. != null and . != ""))) as $raw_ts
      | if ((.created_at == null or .created_at == "") and (.run_started_at == null or .run_started_at == "")) then
          "FAIL\trun \(.id) missing created_at and run_started_at timestamps"
        elif (($raw_ts | map(parse_iso) | any(. == null))) then
          "FAIL\trun \(.id) has invalid ISO-8601 UTC timestamp"
        else
          ($raw_ts | map(parse_iso) | min) as $oldest
          | ($now - $oldest) as $age
          | if ($age > $max_age) then
              "FAIL\trun \(.id) is stale (age \($age)s > max \($max_age)s)"
            elif ($age < -300) then
              "FAIL\trun \(.id) timestamp is in the future (skew \(-$age)s)"
            else
              "OK\t\(.id)\t\(.run_attempt)\t\((.pull_requests // []) | length)\t\(.html_url // "")"
            end
        end
    end
    ' "$detail_file" 2>"$WORK_DIR/jq.err")"; then
    die_err "failed parsing run detail for run ${listed_id}: $(cat "$WORK_DIR/jq.err")"
  fi

  local tag rest
  tag="${detail_verdict%%$'\t'*}"
  rest="${detail_verdict#*$'\t'}"
  if [ "$tag" = "ERR" ]; then
    die_err "$rest"
  fi
  if [ "$tag" != "OK" ]; then
    VERIFY_ERR="$rest"
    return 1
  fi

  local run_id run_attempt pr_list_len run_url
  IFS=$'\t' read -r _ run_id run_attempt pr_list_len run_url <<<"$detail_verdict"

  # GitHub clears run.pull_requests to [] after a PR is merged and its branch is
  # deleted (even for same-repo non-fork PRs). When empty on a PR run, verify via
  # /commits/<pr_head_sha>/pulls that PR #$pr_num (base=main, head.sha==target_sha)
  # is present and that any other associated PR is strictly an already-merged
  # same-repo PR into dev whose merge_commit_sha == target_sha (and head.sha !=
  # target_sha, i.e., target_sha was created by squash/merging that PR into dev
  # and could never have triggered a pull_request run on it). Any competing PR
  # sharing head.sha == target_sha on another branch still fails closed.
  if [ "$mode" = "pr" ] && [ "$pr_list_len" -eq 0 ]; then
    local head_pulls_raw="$WORK_DIR/head-pulls-${run_id}.raw"
    local head_pulls_file="$WORK_DIR/head-pulls-${run_id}.json"
    gh_api_get "repos/${REPO}/commits/${target_sha}/pulls?per_page=100" 1 "$head_pulls_raw"
    if ! jq -s '[ .[] | (if type == "array" then .[] else error("malformed head pulls payload") end) ]' \
      "$head_pulls_raw" >"$head_pulls_file" 2>"$WORK_DIR/jq.err"; then
      die_err "failed parsing pulls for PR head commit ${target_sha}: $(cat "$WORK_DIR/jq.err")"
    fi
    local head_pulls_verdict
    if ! head_pulls_verdict="$(jq -r \
      --arg repo "$REPO" \
      --arg target_sha "$target_sha" \
      --argjson pr_num "$pr_num" \
      '
      def is_target_main_pr:
        type == "object"
        and .number == $pr_num
        and .base != null
        and .base.ref == "main"
        and .base.repo != null
        and .base.repo.full_name == $repo
        and .head != null
        and .head.sha == $target_sha;
      def is_merged_dev_ancestor_pr:
        type == "object"
        and .number != $pr_num
        and .state == "closed"
        and (.merged_at | type == "string" and length > 0)
        and .merge_commit_sha == $target_sha
        and .base != null
        and .base.ref == "dev"
        and .base.repo != null
        and .base.repo.full_name == $repo
        and .head != null
        and .head.sha != $target_sha
        and .head.repo != null
        and .head.repo.full_name == $repo
        and .head.repo.fork == false;
      if (type != "array" or length == 0) then
        "FAIL\tno PRs associated with head commit while run.pull_requests is empty"
      elif (any(.[]; is_target_main_pr) | not) then
        "FAIL\thead commit pulls do not include target main PR #\($pr_num) while run.pull_requests is empty"
      elif (all(.[]; is_target_main_pr or is_merged_dev_ancestor_pr) | not) then
        "FAIL\thead commit has competing or non-main PR(s) while run.pull_requests is empty"
      else
        "OK"
      end
      ' "$head_pulls_file" 2>"$WORK_DIR/jq.err")"; then
      die_err "failed evaluating pulls for PR head commit ${target_sha}: $(cat "$WORK_DIR/jq.err")"
    fi
    if [ "$head_pulls_verdict" != "OK" ]; then
      VERIFY_ERR="run ${run_id}: ${head_pulls_verdict#FAIL$'\t'}"
      return 1
    fi
  fi

  # Sanitize/validate run_url strictly so no untrusted markup or cross-repo URL enters summaries/notes.
  local expected_url="https://github.com/${REPO}/actions/runs/${run_id}"
  local expected_attempt_url="${expected_url}/attempts/${run_attempt}"
  if [ -z "$run_url" ]; then
    run_url="$expected_url"
  elif [ "$run_url" != "$expected_url" ] && [ "$run_url" != "$expected_attempt_url" ]; then
    VERIFY_ERR="run ${run_id} has unexpected html_url (${run_url})"
    return 1
  fi

  # Paginated attempt jobs check (applies to BOTH direct main and PR-reuse):
  #   1. Every known required job must be present.
  #   2. EVERY job in the attempt must be completed, conclusion == success,
  #      matching run_id/attempt, and fresh — except jobs explicitly listed on
  #      the workflow's narrow advisory allowlist (gosec in security.yml only).
  local jobs_raw="$WORK_DIR/jobs-${run_id}-${run_attempt}.raw"
  local jobs_file="$WORK_DIR/jobs-${run_id}-${run_attempt}.json"
  gh_api_get "repos/${REPO}/actions/runs/${run_id}/attempts/${run_attempt}/jobs?per_page=100" 1 "$jobs_raw"
  if ! jq -s '[ .[] | (if (type == "object" and (.jobs | type == "array")) then .jobs[] else error("malformed jobs payload") end) ]' \
    "$jobs_raw" >"$jobs_file" 2>"$WORK_DIR/jq.err"; then
    die_err "failed parsing jobs for run ${run_id} attempt ${run_attempt}: $(cat "$WORK_DIR/jq.err")"
  fi

  local jobs_verdict
  if ! jobs_verdict="$(jq -r \
    --argjson req_jobs "$REQUIRED_JOBS_JSON" \
    --argjson advisory_jobs "$ADVISORY_JOBS_JSON" \
    --argjson run_id "$run_id" \
    --argjson run_attempt "$run_attempt" \
    --argjson now "$NOW_EPOCH" \
    --argjson max_age "$MAX_AGE" \
    '
    def parse_iso:
      if (type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$")) then
        (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
      else
        null
      end;
    def check_job_ts($j):
      if ($j.started_at == null or $j.started_at == "" or $j.completed_at == null or $j.completed_at == "") then
        "job \($j.name) missing started_at or completed_at timestamp"
      else
        ([$j.started_at, $j.completed_at] | map(parse_iso)) as $parsed
        | if ($parsed | any(. == null)) then
            "job \($j.name) has invalid timestamp"
          else
            ($parsed | min) as $oldest
            | ($now - $oldest) as $age
            | if $age > $max_age then
                "job \($j.name) is stale (age \($age)s > max \($max_age)s)"
              elif $age < -300 then
                "job \($j.name) timestamp is in the future (skew \(-$age)s)"
              else
                null
              end
          end
      end;
    . as $all_jobs
    | [
        (
          $req_jobs[] as $want
          | ([$all_jobs[] | select(type == "object" and .name == $want)]) as $matches
          | if ($matches | length) == 0 then
              "missing required job: \($want)"
            else
              empty
            end
        ),
        (
          $all_jobs[] as $job
          | if ($job | type) != "object" then
              "malformed job entry in attempt jobs list"
            elif (($job.name | type) != "string" or ($job.name | length) == 0) then
              "job entry missing name"
            elif ($job.run_id != null and $job.run_id != $run_id) then
              "job \($job.name) run_id mismatch (\($job.run_id) != \($run_id))"
            elif ($job.run_attempt != null and (($job.run_attempt | type) != "number" or $job.run_attempt > $run_attempt)) then
              "job \($job.name) run_attempt mismatch (\($job.run_attempt) > \($run_attempt))"
            elif ($advisory_jobs | index($job.name)) != null then
              empty
            elif ($job.status != "completed" or $job.conclusion != "success") then
              "job \($job.name) not green (status=\($job.status // "<none>"), conclusion=\($job.conclusion // "<none>"))"
            else
              (check_job_ts($job) // empty)
            end
        )
      ] as $problems
    | if ($problems | length) > 0 then
        "FAIL\t" + ($problems | join("; "))
      else
        "OK"
      end
    ' "$jobs_file" 2>"$WORK_DIR/jq.err")"; then
    die_err "failed evaluating jobs for run ${run_id} attempt ${run_attempt}: $(cat "$WORK_DIR/jq.err")"
  fi

  if [ "$jobs_verdict" != "OK" ]; then
    VERIFY_ERR="run ${run_id} attempt ${run_attempt}: ${jobs_verdict#FAIL$'\t'}"
    return 1
  fi

  VERIFY_RUN_ID="$run_id"
  VERIFY_RUN_ATTEMPT="$run_attempt"
  VERIFY_RUN_URL="$run_url"
  return 0
}

# ---------------------------------------------------------------------------
# Check 1: Direct main run on RELEASE_SHA.
# ---------------------------------------------------------------------------
main_runs_file="$(fetch_workflow_runs "$SHA")"
main_pick="$(jq -r \
  --arg repo "$REPO" \
  --arg wf_path "$WF_PATH" \
  --arg sha "$SHA" \
  '
  def parse_iso:
    if (type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$")) then
      (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
    else
      null
    end;
  [ .[]
    | select(
        type == "object"
        and .repository != null
        and .repository.full_name == $repo
        and .path == $wf_path
        and .head_sha == $sha
        and .head_branch == "main"
        and (.event == "push" or .event == "workflow_dispatch" or .event == "schedule")
      )
  ] as $rows
  | if ($rows | length) == 0 then
      "NONE"
    elif ($rows | any((.created_at | parse_iso) == null or ((.id | type) != "number") or (.id != (.id | floor)) or (.id < 1))) then
      "BAD\tmain workflow run missing valid created_at or integer id"
    else
      ($rows | sort_by([(.created_at | parse_iso), .id]) | last) as $latest
      | "FOUND\t\($latest.id)\t\($latest.run_attempt // 0)\t\($latest.event // "")"
    end
  ' "$main_runs_file")"

if [ "${main_pick%%$'\t'*}" = "BAD" ]; then
  fail_not_green "${main_pick#BAD$'\t'}"
fi
if [ "${main_pick%%$'\t'*}" = "FOUND" ]; then
  IFS=$'\t' read -r _ main_id main_attempt main_event <<<"$main_pick"
  if verify_candidate_run "main" "$SHA" "$main_id" "$main_attempt"; then
    reason="verified direct main ${main_event} run ${VERIFY_RUN_ID} (attempt ${VERIFY_RUN_ATTEMPT})"
    emit_result true "main" "" "" "$VERIFY_RUN_ID" "$VERIFY_RUN_ATTEMPT" "$VERIFY_RUN_URL" "$reason"
    exit 0
  else
    # A direct main run exists for RELEASE_SHA and its latest run/attempt is
    # NOT green or is stale: fail closed; never fall back to an older PR run.
    fail_not_green "latest main run failed verification: ${VERIFY_ERR}"
  fi
fi

# ---------------------------------------------------------------------------
# Check 2: Verified PR-CI reuse (only when no direct main run exists).
# ---------------------------------------------------------------------------
pulls_raw="$WORK_DIR/pulls.raw"
pulls_file="$WORK_DIR/pulls.json"
gh_api_get "repos/${REPO}/commits/${SHA}/pulls?per_page=100" 1 "$pulls_raw"
if ! jq -s '[ .[] | (if type == "array" then .[] else error("malformed pulls payload") end) ]' \
  "$pulls_raw" >"$pulls_file" 2>"$WORK_DIR/jq.err"; then
  die_err "failed parsing pulls for commit ${SHA}: $(cat "$WORK_DIR/jq.err")"
fi

pr_pick="$(jq -r \
  --arg repo "$REPO" \
  --arg sha "$SHA" \
  '
  [ .[] | select(type == "object" and .merge_commit_sha == $sha) ] as $matches
  | if ($matches | length) == 0 then
      "FAIL\tno merged PR has merge_commit_sha == release SHA"
    elif ($matches | length) > 1 then
      "FAIL\tambiguous: \($matches | length) PRs match release SHA"
    else
      ($matches[0]) as $pr
      | if ($pr.merged_at == null or ($pr.merged_at | type) != "string" or ($pr.merged_at | length) == 0) then
          "FAIL\tPR #\($pr.number // "?") is not merged (merged_at is null)"
        elif (($pr | has("state")) and $pr.state != "closed") then
          "FAIL\tPR #\($pr.number // "?") is not closed (state=\($pr.state // "<none>"))"
        elif (($pr | has("draft")) and $pr.draft == true) then
          "FAIL\tPR #\($pr.number // "?") is marked draft"
        elif ($pr.base == null or $pr.base.ref != "main") then
          "FAIL\tPR #\($pr.number // "?") base ref is \($pr.base.ref // "<none>"), expected main"
        elif ($pr.base.repo == null or $pr.base.repo.full_name != $repo) then
          "FAIL\tPR #\($pr.number // "?") base repo mismatch (\($pr.base.repo.full_name // "<none>"))"
        elif ($pr.head == null or $pr.head.repo == null) then
          "FAIL\tPR #\($pr.number // "?") missing head repository metadata (deleted or fork repo)"
        elif ($pr.head.repo.full_name != $repo) then
          "FAIL\tPR #\($pr.number // "?") head repo \($pr.head.repo.full_name // "<none>") != \($repo) (cross-repo/fork PR rejected)"
        elif ($pr.head.repo.fork != false) then
          "FAIL\tPR #\($pr.number // "?") head repo is a fork (fork=\($pr.head.repo.fork))"
        elif (($pr.number | type) != "number" or $pr.number != ($pr.number | floor) or $pr.number < 1) then
          "FAIL\tPR has invalid number"
        elif (($pr.head.sha | type) != "string" or ($pr.head.sha | test("^[0-9a-f]{40}$") | not)) then
          "FAIL\tPR #\($pr.number) has invalid head SHA"
        elif (($pr.head.ref | type) != "string" or ($pr.head.ref | length) == 0) then
          "FAIL\tPR #\($pr.number) missing head branch ref"
        else
          "OK\t\($pr.number)\t\($pr.head.sha)\t\($pr.head.ref)"
        end
    end
  ' "$pulls_file")"

if [ "${pr_pick%%$'\t'*}" != "OK" ]; then
  fail_not_green "${pr_pick#FAIL$'\t'}"
fi

IFS=$'\t' read -r _ pr_number pr_head_sha pr_head_ref <<<"$pr_pick"

# Exact git tree equality between RELEASE_SHA and pr.head.sha.
release_tree="$(fetch_commit_tree "$SHA")"
pr_head_tree="$(fetch_commit_tree "$pr_head_sha")"
if [ "$release_tree" != "$pr_head_tree" ]; then
  fail_not_green "tree mismatch: release commit tree ${release_tree:0:12} != PR #${pr_number} head tree ${pr_head_tree:0:12}"
fi

pr_runs_file="$(fetch_workflow_runs "$pr_head_sha")"
pr_run_pick="$(jq -r \
  --arg repo "$REPO" \
  --arg wf_path "$WF_PATH" \
  --arg pr_head_sha "$pr_head_sha" \
  --arg pr_head_ref "$pr_head_ref" \
  --argjson pr_num "$pr_number" \
  '
  def parse_iso:
    if (type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]+)?Z$")) then
      (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601)
    else
      null
    end;
  [ .[]
    | select(
        type == "object"
        and .repository != null
        and .repository.full_name == $repo
        and .path == $wf_path
        and .head_sha == $pr_head_sha
        and .head_branch == $pr_head_ref
        and .event == "pull_request"
        and .head_repository != null
        and .head_repository.full_name == $repo
        and .head_repository.fork == false
        and (.pull_requests | type) == "array"
        and ((.pull_requests | length) == 0 or any(.pull_requests[]; .number == $pr_num))
      )
  ] as $rows
  | if ($rows | length) == 0 then
      "NONE"
    elif ($rows | any((.created_at | parse_iso) == null or ((.id | type) != "number") or (.id != (.id | floor)) or (.id < 1))) then
      "BAD\tPR workflow run missing valid created_at or integer id"
    else
      ($rows | sort_by([(.created_at | parse_iso), .id]) | last) as $latest
      | "FOUND\t\($latest.id)\t\($latest.run_attempt // 0)"
    end
  ' "$pr_runs_file")"

if [ "${pr_run_pick%%$'\t'*}" = "BAD" ]; then
  fail_not_green "${pr_run_pick#BAD$'\t'}"
fi
if [ "${pr_run_pick%%$'\t'*}" != "FOUND" ]; then
  fail_not_green "no matching pull_request run for ${WORKFLOW} on PR #${pr_number} head ${pr_head_sha:0:7}"
fi

IFS=$'\t' read -r _ pr_run_id pr_run_attempt <<<"$pr_run_pick"
if verify_candidate_run "pr" "$pr_head_sha" "$pr_run_id" "$pr_run_attempt" "$pr_number" "$pr_head_ref"; then
  reason="verified PR #${pr_number} pull_request run ${VERIFY_RUN_ID} (attempt ${VERIFY_RUN_ATTEMPT}, tree matches release SHA)"
  emit_result true "pr-reuse" "$pr_number" "$pr_head_sha" "$VERIFY_RUN_ID" "$VERIFY_RUN_ATTEMPT" "$VERIFY_RUN_URL" "$reason"
  exit 0
fi

fail_not_green "PR #${pr_number} run failed verification: ${VERIFY_ERR}"
