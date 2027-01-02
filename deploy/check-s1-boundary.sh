#!/usr/bin/env bash
# Enforce S1 crate boundary: hogman-hostd must never depend on any client crate.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

match_forbidden_client_crate() {
  awk '{print $1}' | grep -Fx \
    -e hogman-cli \
    -e hogman-client-core \
    -e hogman-owner-keys \
    -e hogman-client-ops \
    -e hogman-desktop-platform \
    -e hogman-host-ops \
    -e hogman-api-server \
    -e hogman-daemon \
    -e hogman-tui \
    -e hogman-send \
    -e hogman-test-support
}

# Negative self-test: ensure the matcher actually fires on synthetic violations.
for synthetic_crate in hogman-cli hogman-desktop-platform hogman-host-ops; do
  if ! printf '%s v0.0.0\n' "$synthetic_crate" | match_forbidden_client_crate >/dev/null; then
    echo "S1 check self-test failed: forbidden-crate matcher did not match synthetic ${synthetic_crate}" >&2
    exit 1
  fi
done

cargo test -p hogman-hostd --test embedded_hostd_tests --locked s1_crate_boundary
tree_out="$(cargo tree -p hogman-hostd --locked --edges normal,build --prefix none -f "{p}")"
[ -n "$tree_out" ] || { echo "S1 check: cargo tree produced empty output" >&2; exit 1; }
rc=0
matches="$(printf '%s\n' "$tree_out" | match_forbidden_client_crate)" || rc=$?
if [ "$rc" -eq 0 ]; then
  echo "S1 crate-boundary violation: hogman-hostd depends on forbidden client crate(s): $matches" >&2
  exit 1
elif [ "$rc" -ne 1 ]; then
  echo "S1 check error: grep exited with status $rc" >&2
  exit 1
fi
echo "S1 crate boundary OK"
