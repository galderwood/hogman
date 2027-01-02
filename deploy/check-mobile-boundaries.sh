#!/usr/bin/env bash
# Enforce mobile-clean core crate boundary (Phase 1 / Phase 6):
# Core crates intended for iOS/Android embedding must never pull desktop,
# hostd, acme, or Windows/macOS process-inspection crates on mobile targets.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

MOBILE_CLEAN_CRATES=(
  hogman-dag
  hogman-net
  hogman-owner-keys
  hogman-client-core
  hogman-client-ops
)

MOBILE_TARGETS=(
  aarch64-apple-ios
  aarch64-linux-android
)

match_forbidden_mobile_crate() {
  awk '{print $1}' | grep -Fx \
    -e hogman-desktop-platform \
    -e hogman-host-ops \
    -e hogman-hostd \
    -e hogman-acme \
    -e hogman-win-proc \
    -e hogman-darwin-proc \
    -e hogman-api-server \
    -e hogman-daemon \
    -e hogman-tui \
    -e hogman-send \
    -e hogman-cli \
    -e hogman-test-support \
    -e windows-sys \
    -e windows-targets \
    -e windows-core
}

# Negative self-test: ensure the matcher actually fires on synthetic violations.
for synthetic_crate in \
  hogman-desktop-platform \
  hogman-host-ops \
  hogman-hostd \
  hogman-acme \
  hogman-win-proc \
  hogman-darwin-proc \
  windows-sys; do
  if ! printf '%s v0.0.0\n' "$synthetic_crate" | match_forbidden_mobile_crate >/dev/null; then
    echo "Mobile boundary self-test failed: forbidden-crate matcher did not match synthetic ${synthetic_crate}" >&2
    exit 1
  fi
done

pkg_args=()
for crate in "${MOBILE_CLEAN_CRATES[@]}"; do
  pkg_args+=(-p "$crate")
done

for target in "${MOBILE_TARGETS[@]}"; do
  tree_out="$(cargo tree "${pkg_args[@]}" --target "$target" --locked --edges normal,build --prefix none -f "{p}")"
  [ -n "$tree_out" ] || { echo "Mobile boundary check: cargo tree produced empty output for ${target}" >&2; exit 1; }
  rc=0
  matches="$(printf '%s\n' "$tree_out" | match_forbidden_mobile_crate | sort -u)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "Mobile crate-boundary violation on ${target}: mobile-clean core crates depend on forbidden crate(s):" >&2
    printf '%s\n' "$matches" >&2
    exit 1
  elif [ "$rc" -ne 1 ]; then
    echo "Mobile boundary check error on ${target}: grep exited with status $rc" >&2
    exit 1
  fi
done

echo "Mobile crate boundaries OK (${#MOBILE_CLEAN_CRATES[@]} crates x ${#MOBILE_TARGETS[@]} targets)"
