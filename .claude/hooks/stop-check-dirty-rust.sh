#!/usr/bin/env bash
# Claude Code Stop hook: fast compile check when Rust files are dirty.
#
# - Exits 0 immediately if stop_hook_active is true (prevents infinite loops).
# - Exits 0 immediately if git status has no modified/untracked .rs or
#   Cargo.toml files so read-only review/Q&A sessions incur zero friction.
# - Otherwise runs `cargo check --workspace --tests --locked`; on pass removes
#   its temp log and exits 0; on failure preserves the full untruncated log
#   (0600, D-56), prints the log path plus full stderr diagnostics, and
#   exits 2.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# Read stdin payload once (non-blocking if empty/closed).
PAYLOAD=""
if [ ! -t 0 ]; then
  PAYLOAD="$(cat || true)"
fi

is_stop_hook_active() {
  local json="$1"
  [ -n "$json" ] || return 1
  if command -v jq >/dev/null 2>&1; then
    local val
    val="$(printf '%s' "$json" | jq -r 'if .stop_hook_active == true then "true" else "false" end' 2>/dev/null || echo "false")"
    [ "$val" = "true" ]
    return $?
  fi
  if command -v python3 >/dev/null 2>&1; then
    printf '%s' "$json" | python3 -I -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(data, dict) and data.get("stop_hook_active") is True else 1)
'
    return $?
  fi
  return 1
}

if is_stop_hook_active "$PAYLOAD"; then
  exit 0
fi

# Fast path: skip cargo check if no Rust source or Cargo.toml is modified/untracked.
DIRTY="$(git -C "$REPO_ROOT" status --porcelain --untracked-files=all 2>/dev/null || true)"
if [ -z "$DIRTY" ] || ! printf '%s\n' "$DIRTY" | grep -qE '(\.rs"?$|(/| )Cargo\.toml"?$)'; then
  exit 0
fi

command -v cargo >/dev/null 2>&1 || exit 0

umask 077
TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/hogman-stop-check.XXXXXX")"
chmod 600 "$TMP_OUT"

if (cd "$REPO_ROOT" && cargo check --workspace --tests --locked >"$TMP_OUT" 2>&1); then
  rm -f "$TMP_OUT"
  exit 0
fi

echo "stop-check-dirty-rust: cargo check --workspace --tests --locked failed" >&2
echo "full log (0600): $TMP_OUT" >&2
cat "$TMP_OUT" >&2
exit 2
