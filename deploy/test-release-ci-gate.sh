#!/usr/bin/env bash
# Offline stubbed-gh unit test for .github/workflows/release.yml's CI gate
# (8 cases: green direct, green via matched ^2 PR head, mismatched PR,
# skipped-only, third-party app slug, missing/null app, wrong check name,
# and third-party app on merged PR head).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RELEASE_YML="$REPO_ROOT/.github/workflows/release.yml"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "  ok: $*" >&2; }

# Extract the exact CI-gate block from .github/workflows/release.yml.
GATE_SNIPPET="$TMP/gate.sh"
python3 -I - "$RELEASE_YML" "$GATE_SNIPPET" <<'PY'
import sys
raw = open(sys.argv[1], encoding="utf-8").read().splitlines()
start = next(i for i, l in enumerate(raw) if "check_ci_gate_green()" in l)
end = next(i for i in range(start, len(raw)) if 'echo "tag=$tag"' in raw[i]) - 1
# Walk back to include the 40-hex guard line right before check_ci_gate_green()
start -= 1
body = [l[10:] if l.startswith("          ") else l for l in raw[start:end]]
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write("set -euo pipefail\n" + "\n".join(body) + "\n")
PY

# Create a tiny git repo with a direct commit and a merge commit (main + pr_head).
GIT_REPO="$TMP/repo"
mkdir -p "$GIT_REPO"
git -C "$GIT_REPO" init -q -b main
git -C "$GIT_REPO" config user.name test
git -C "$GIT_REPO" config user.email test@example.com
echo "base" > "$GIT_REPO/f.txt"
git -C "$GIT_REPO" add f.txt
git -C "$GIT_REPO" commit -q -m "base"
DIRECT_SHA="$(git -C "$GIT_REPO" rev-parse HEAD)"

git -C "$GIT_REPO" checkout -q -b feat
echo "feat" > "$GIT_REPO/f.txt"
git -C "$GIT_REPO" commit -q -am "feat"
PR_HEAD_SHA="$(git -C "$GIT_REPO" rev-parse HEAD)"

git -C "$GIT_REPO" checkout -q main
git -C "$GIT_REPO" merge -q --no-ff feat -m "merge feat"
MERGE_SHA="$(git -C "$GIT_REPO" rev-parse HEAD)"

# Create stubbed gh on PATH.
BIN_DIR="$TMP/bin"
mkdir -p "$BIN_DIR"
cat > "$BIN_DIR/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
# Enforce exact single-arg `gh api <endpoint>` (catches invalid --jq --arg bugs).
[ "$1" = "api" ] && [ "$#" -eq 2 ] || { echo "gh stub: unexpected args: $*" >&2; exit 2; }
endpoint="$2"
case "${STUB_CASE:-}" in
  direct_green)
    echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"github-actions"},"status":"completed","conclusion":"success"}]}' ;;
  direct_skipped)
    echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"github-actions"},"status":"completed","conclusion":"skipped"}]}' ;;
  direct_third_party_app)
    echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"third-party-app"},"status":"completed","conclusion":"success"},{"name":"ci (v2 gate)","app":{"slug":"github-actions"},"status":"completed","conclusion":"skipped"}]}' ;;
  direct_missing_app)
    echo '{"check_runs":[{"name":"ci (v2 gate)","status":"completed","conclusion":"success"},{"name":"ci (v2 gate)","app":null,"status":"completed","conclusion":"success"}]}' ;;
  direct_wrong_name)
    echo '{"check_runs":[{"name":"other-check","app":{"slug":"github-actions"},"status":"completed","conclusion":"success"}]}' ;;
  merge_green)
    if [[ "$endpoint" == *"/commits/${MERGE_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[]}'
    elif [[ "$endpoint" == *"/commits/${MERGE_SHA}/pulls"* ]]; then
      printf '[{"base":{"ref":"main"},"merged_at":"2026-12-22T00:00:00Z","merge_commit_sha":"%s","head":{"sha":"%s"}}]\n' "$MERGE_SHA" "$PR_HEAD_SHA"
    elif [[ "$endpoint" == *"/commits/${PR_HEAD_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"github-actions"},"status":"completed","conclusion":"success"}]}'
    else
      echo '{}'
    fi ;;
  merge_mismatch)
    if [[ "$endpoint" == *"/commits/${MERGE_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[]}'
    elif [[ "$endpoint" == *"/commits/${MERGE_SHA}/pulls"* ]]; then
      printf '[{"base":{"ref":"dev"},"merged_at":"2026-12-22T00:00:00Z","merge_commit_sha":"%s","head":{"sha":"%s"}}]\n' "$MERGE_SHA" "$PR_HEAD_SHA"
    elif [[ "$endpoint" == *"/commits/${PR_HEAD_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"github-actions"},"status":"completed","conclusion":"success"}]}'
    else
      echo '{}'
    fi ;;
  merge_third_party_app)
    if [[ "$endpoint" == *"/commits/${MERGE_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[]}'
    elif [[ "$endpoint" == *"/commits/${MERGE_SHA}/pulls"* ]]; then
      printf '[{"base":{"ref":"main"},"merged_at":"2026-12-22T00:00:00Z","merge_commit_sha":"%s","head":{"sha":"%s"}}]\n' "$MERGE_SHA" "$PR_HEAD_SHA"
    elif [[ "$endpoint" == *"/commits/${PR_HEAD_SHA}/check-runs"* ]]; then
      echo '{"check_runs":[{"name":"ci (v2 gate)","app":{"slug":"third-party-app"},"status":"completed","conclusion":"success"}]}'
    else
      echo '{}'
    fi ;;
  *) echo "unknown STUB_CASE" >&2; exit 2 ;;
esac
GH
chmod +x "$BIN_DIR/gh"

run_case() {
  local stub_case="$1" target_sha="$2"
  (
    cd "$GIT_REPO"
    PATH="$BIN_DIR:$PATH" \
    GITHUB_REPOSITORY="galderwood/hogman" \
    STUB_CASE="$stub_case" \
    MERGE_SHA="$MERGE_SHA" \
    PR_HEAD_SHA="$PR_HEAD_SHA" \
    full="$target_sha" \
      bash "$GATE_SNIPPET"
  )
}

run_case direct_green "$DIRECT_SHA" >/dev/null || fail "case 1 (green direct) should pass"
ok "case 1: green direct commit passes"

run_case merge_green "$MERGE_SHA" >/dev/null || fail "case 2 (green via matched ^2 PR head) should pass"
ok "case 2: green via matched merged-PR ^2 head passes"

if run_case merge_mismatch "$MERGE_SHA" >/dev/null 2>&1; then
  fail "case 3 (mismatched PR base.ref=dev) should fail"
fi
ok "case 3: mismatched PR base ref fails closed"

if run_case direct_skipped "$DIRECT_SHA" >/dev/null 2>&1; then
  fail "case 4 (skipped-only conclusion) should fail"
fi
ok "case 4: skipped-only check run fails closed"

if run_case direct_third_party_app "$DIRECT_SHA" >/dev/null 2>&1; then
  fail "case 5 (non-github-actions app.slug) should fail"
fi
ok "case 5: third-party app.slug check run fails closed"

if run_case direct_missing_app "$DIRECT_SHA" >/dev/null 2>&1; then
  fail "case 6 (missing/null app.slug) should fail"
fi
ok "case 6: missing/null app.slug check run fails closed"

if run_case direct_wrong_name "$DIRECT_SHA" >/dev/null 2>&1; then
  fail "case 7 (wrong check_run name) should fail"
fi
ok "case 7: wrong check_run name fails closed"

if run_case merge_third_party_app "$MERGE_SHA" >/dev/null 2>&1; then
  fail "case 8 (third-party app on merged PR head) should fail"
fi
ok "case 8: third-party app check run on merged PR head fails closed"

echo "PASS: all 8 release.yml CI gate tests passed"
