#!/usr/bin/env bash
# Verify that core/join-page/start.sh's SHA256SUMS awk parser uses only classic
# portable awk syntax (no {n} interval quantifiers, which fail on Debian 12 and
# Ubuntu 22.04 mawk 1.3.4-20200120) and behaves identically across available awk
# implementations.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
START_SH="$REPO/core/join-page/start.sh"
REQUIRE_ALL=0
if [ "${1:-}" = "--require-all" ]; then
  REQUIRE_ALL=1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

# Extract the exact awk program from start.sh (single source of truth).
python3 - "$START_SH" "$TMP/parse.awk" <<'PY'
import re, sys

src = open(sys.argv[1], encoding="utf-8").read()
m = re.search(r"""_want="\$\(awk -v f="\$file" '\n(.*?)\n  ' "\$_tmp/SHA256SUMS"\)" """, src + " ", re.S)
if not m:
    sys.exit("could not extract SHA256SUMS awk program from start.sh")
prog = m.group(1)

# Static guard: classic mawk 1.3.4 (20200120) does not support {n} or {n,m}
# regex interval expressions. Reject any regex containing one.
if re.search(r"/[^/\n]*\{[0-9]+(,[0-9]*)?\}[^/\n]*/", prog):
    sys.exit("start.sh awk parser contains a non-portable {n} regex interval")

open(sys.argv[2], "w", encoding="utf-8").write(prog + "\n")
PY

D1="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
D2="FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210"
D2_LC="fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
D3="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

# Signed metadata header lines (# hogman-release-version / # hogman-release-serial),
# standard two-space, binary-mode '*', uppercase + CRLF, near-match names, and malformed rows.
printf '# hogman-release-version: 2026.12.14-a84a9e1\n# hogman-release-serial: 1797200000\n' > "$TMP/sums.txt"
printf '%s  hogman-Linux-aarch64\n' "$D1" >> "$TMP/sums.txt"
printf '%s *hogman-Darwin-arm64\r\n' "$D2" >> "$TMP/sums.txt"
printf '%s  hogman-Linux-aarch64.bak\n' "$D3" >> "$TMP/sums.txt"
printf '%s  my-hogman-Linux-aarch64\n' "$D3" >> "$TMP/sums.txt"
printf '%s  hogman-short63\n' "${D1%?}" >> "$TMP/sums.txt"
printf '%s0  hogman-long65\n' "$D1" >> "$TMP/sums.txt"
printf '%s hogman-one-space\n' "$D1" >> "$TMP/sums.txt"
printf 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  hogman-nonhex\n' >> "$TMP/sums.txt"
printf '  %s  hogman-leading-space\n' "$D1" >> "$TMP/sums.txt"

printf '%s  hogman-Linux-aarch64\n%s  hogman-Linux-aarch64\n' "$D1" "$D3" > "$TMP/dup.txt"

run_case() {
  local label="$1"
  shift
  local got rc

  got="$("$@" -v f="hogman-Linux-aarch64" -f "$TMP/parse.awk" "$TMP/sums.txt")"
  [ "$got" = "$D1" ] || { echo "FAIL [$label]: two-space match got '$got', want '$D1'" >&2; exit 1; }

  got="$("$@" -v f="hogman-Darwin-arm64" -f "$TMP/parse.awk" "$TMP/sums.txt")"
  [ "$got" = "$D2_LC" ] || { echo "FAIL [$label]: binary-mode uppercase CRLF got '$got', want '$D2_LC'" >&2; exit 1; }

  for bad in hogman-short63 hogman-long65 hogman-one-space hogman-nonhex hogman-leading-space hogman-missing; do
    got="$("$@" -v f="$bad" -f "$TMP/parse.awk" "$TMP/sums.txt")"
    [ -z "$got" ] || { echo "FAIL [$label]: invalid/missing target '$bad' unexpectedly matched '$got'" >&2; exit 1; }
  done

  set +e
  got="$("$@" -v f="hogman-Linux-aarch64" -f "$TMP/parse.awk" "$TMP/dup.txt")"
  rc=$?
  set -e
  [ "$rc" -eq 9 ] || { echo "FAIL [$label]: duplicate entry exited $rc (out='$got'), want 9" >&2; exit 1; }

  echo "ok   start.sh SHA256SUMS parser ($label)"
}

tested=0
if command -v awk >/dev/null 2>&1; then
  run_case "awk" awk
  tested=$((tested + 1))
fi
if command -v mawk >/dev/null 2>&1; then
  run_case "mawk" mawk
  tested=$((tested + 1))
elif [ "$REQUIRE_ALL" -eq 1 ]; then
  echo "FAIL: --require-all set but mawk is not installed" >&2; exit 1
fi
if command -v gawk >/dev/null 2>&1; then
  run_case "gawk" gawk
  run_case "gawk --traditional" gawk --traditional
  tested=$((tested + 2))
elif [ "$REQUIRE_ALL" -eq 1 ]; then
  echo "FAIL: --require-all set but gawk is not installed" >&2; exit 1
fi
if command -v original-awk >/dev/null 2>&1; then
  run_case "original-awk" original-awk
  tested=$((tested + 1))
elif [ "$REQUIRE_ALL" -eq 1 ]; then
  echo "FAIL: --require-all set but original-awk is not installed" >&2; exit 1
fi
if command -v busybox >/dev/null 2>&1; then
  run_case "busybox awk" busybox awk
  tested=$((tested + 1))
elif [ "$REQUIRE_ALL" -eq 1 ]; then
  echo "FAIL: --require-all set but busybox is not installed" >&2; exit 1
fi

[ "$tested" -gt 0 ] || { echo "FAIL: no awk implementation found" >&2; exit 1; }
echo "start.sh SHA256SUMS parser passed across $tested awk implementation(s)"
