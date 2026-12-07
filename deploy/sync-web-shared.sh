#!/usr/bin/env bash
# Keep shared web JS, CSS, and icon assets in sync across core/join-page/,
# core/portal/, and browser-ext/src/shared/icons/.
#
# Usage:
#   deploy/sync-web-shared.sh --check   # fail if any copy drifted
#   deploy/sync-web-shared.sh --sync    # copy canonical core/join-page/ assets to targets
set -euo pipefail

cd "$(dirname "$0")/.."

mode="${1:---check}"
case "$mode" in
  --check|--sync) ;;
  *) echo "usage: $0 [--check|--sync]" >&2; exit 2 ;;
esac

# Pairs: "<canonical>:<replica>"
pairs=(
  "core/join-page/commands.js:core/portal/js/share_commands.js"
  "core/join-page/tokens.css:core/portal/tokens.css"
  "core/join-page/base.css:core/portal/base.css"
  "core/join-page/hogman-32.png:core/portal/hogman-32.png"
  "core/join-page/hogman-48.png:core/portal/hogman-48.png"
  "core/join-page/hogman-icon.webp:core/portal/hogman-icon.webp"
  "core/join-page/work-favicon.svg:core/portal/work-favicon.svg"
  "core/join-page/hogman-32.png:browser-ext/src/shared/icons/hogman-32.png"
  "core/join-page/hogman-48.png:browser-ext/src/shared/icons/hogman-48.png"
)

drift=0
for pair in "${pairs[@]}"; do
  src="${pair%%:*}"
  dst="${pair#*:}"
  if [ "$mode" = "--sync" ]; then
    cp "$src" "$dst"
  else
    if ! cmp -s "$src" "$dst"; then
      echo "drift: $src != $dst (run deploy/sync-web-shared.sh --sync)" >&2
      drift=1
    fi
  fi
done

exit "$drift"
