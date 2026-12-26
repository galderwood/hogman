#!/usr/bin/env bash
# Verify Gate 5 Quint spec (formal/hogman_v2.qnt) using the SHA-pinned local toolchain.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

quint="formal/node_modules/.bin/quint"
if [ ! -x "$quint" ]; then
  echo "check-quint: $quint not found; install with: (cd formal && npm ci --ignore-scripts --no-audit --no-fund)" >&2
  exit 1
fi

"$quint" typecheck formal/hogman_v2.qnt
"$quint" test --backend typescript --seed 1 formal/hogman_v2.qnt
"$quint" run --backend typescript --max-samples=500 --max-steps=30 --invariant=AllInvariants --verbosity=1 formal/hogman_v2.qnt
