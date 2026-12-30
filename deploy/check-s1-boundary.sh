#!/usr/bin/env bash
# Enforce S1 crate boundary: hogman-hostd must never depend on any client crate.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

cargo test -p hogman-hostd --test embedded_hostd_tests --locked s1_crate_boundary
tree_out="$(cargo tree -p hogman-hostd --locked --edges normal,build --prefix none -f "{p}")"
[ -n "$tree_out" ] || { echo "S1 check: cargo tree produced empty output" >&2; exit 1; }
if awk '{print $1}' <<<"$tree_out" | grep -FxE 'hogman-cli|hogman-client-core|hogman-owner-keys|hogman-client-ops|hogman-daemon|hogman-tui'; then
  echo "S1 crate-boundary violation: hogman-hostd depends on a client crate" >&2
  exit 1
fi
echo "S1 crate boundary OK"
