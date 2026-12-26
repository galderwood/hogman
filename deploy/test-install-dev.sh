#!/usr/bin/env bash
# Offline verification and loopback HTTP test suite for `deploy/install-dev.sh` (`D-117`).
set -euo pipefail

unset XDG_STATE_HOME
unset HOGMAN_STATE_DIR
unset HOGMAN_DEV_INSTALL_DIR
unset HOGMAN_DEV_RELEASE_BASE_URL

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

INSTALL_DEV_SH="$REPO/deploy/install-dev.sh"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

pass() {
  printf 'PASS: %s\n' "$*"
}

# 1. Static checks: executable bit, bash -n, shellcheck -S error (when available), and policy invariants.
[ -x "$INSTALL_DEV_SH" ] || fail "deploy/install-dev.sh must be executable (chmod 0755)"
bash -n "$INSTALL_DEV_SH" || fail "bash -n deploy/install-dev.sh failed"
pass "deploy/install-dev.sh passes bash -n and executable check"

if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S error "$INSTALL_DEV_SH" || fail "shellcheck -S error deploy/install-dev.sh failed"
  pass "deploy/install-dev.sh passes shellcheck -S error"
fi

# Verify static policy invariants on install-dev.sh and dev-build.yml.
python3 -IB - "$REPO" <<'PY'
import pathlib
import sys

repo = pathlib.Path(sys.argv[1])
sh_text = (repo / "deploy/install-dev.sh").read_text(encoding="utf-8")

for required in (
    "unsigned",
    "dev-only",
    "download integrity only",
    "dev-latest",
    "hogman-dev-SHA256SUMS",
    "HOGMAN_DEV_INSTALL_DIR",
    "HOGMAN_DEV_RELEASE_BASE_URL",
    "HOGMAN_STATE_DIR",
    "hogman.network",
    "hogpen.network",
):
    if required not in sh_text:
        sys.exit(f"FAIL: deploy/install-dev.sh missing required safeguard/text: {required!r}")

if "https://hogman.network/install.sh" in sh_text:
    sys.exit("FAIL: deploy/install-dev.sh must never reference prod https://hogman.network/install.sh")

wf_path = repo / ".github/workflows/dev-build.yml"
if not wf_path.is_file():
    sys.exit("FAIL: missing .github/workflows/dev-build.yml")
wf_text = wf_path.read_text(encoding="utf-8")
for forbidden in (
    "CORE_RELEASE_SIGNING_KEY",
    "CORE_RELEASE_MLDSA87_KEY",
    "PROMOTE_SIGNING_KEY",
    "PROMOTE_MLDSA87_KEY",
    "hogman-PROMOTION",
    "environment: release",
    "environment: promote",
):
    if forbidden in wf_text:
        sys.exit(f"FAIL: .github/workflows/dev-build.yml contains forbidden prod artifact/secret: {forbidden!r}")
for required in (
    "workflow_dispatch:",
    "--features dev-client",
    "hogman-dev-SHA256SUMS",
    "--prerelease",
    "--latest=false",
    "dev-latest",
):
    if required not in wf_text:
        sys.exit(f"FAIL: .github/workflows/dev-build.yml missing required construct: {required!r}")

print("OK: install-dev.sh and dev-build.yml static policy checks passed")
PY
pass "static policy checks passed for install-dev.sh and dev-build.yml"

# 2. Build local fixture server serving dev-latest and dev-pr42 archives over loopback HTTP.
case "$(uname -s)" in
  Darwin) OS_NAME="darwin" ;;
  Linux)  OS_NAME="linux" ;;
  *) fail "unsupported host OS: $(uname -s)" ;;
esac
case "$(uname -m)" in
  arm64|aarch64) ARCH_NAME="aarch64" ;;
  x86_64|amd64)  ARCH_NAME="x86_64" ;;
  *) fail "unsupported host arch: $(uname -m)" ;;
esac
if [ "$OS_NAME" = "darwin" ]; then
  TARGET="${ARCH_NAME}-apple-darwin"
else
  TARGET="${ARCH_NAME}-unknown-linux-musl"
fi

if command -v sha256sum >/dev/null 2>&1; then
  sha256_hex() { sha256sum "$1" | awk '{print tolower($1)}'; }
else
  sha256_hex() { shasum -a 256 "$1" | awk '{print tolower($1)}'; }
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/hogman-test-install-dev.XXXXXX")"
SERVER_PID=""
cleanup() {
  if [ -n "${SERVER_PID:-}" ]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

SRV_ROOT="$TMP/srv"
mkdir -p "$SRV_ROOT/dev-latest" "$SRV_ROOT/dev-pr42" "$SRV_ROOT/dev-badsha" "$SRV_ROOT/dev-badtar"

# Valid fake hogman-dev binary archive
BIN_STAGE="$TMP/bin-stage"
mkdir -p "$BIN_STAGE"
cat > "$BIN_STAGE/hogman-dev" <<'EOF'
#!/bin/sh
echo "hogman-dev 0.2.10-dev (dev-client, non-prod)"
EOF
chmod 0755 "$BIN_STAGE/hogman-dev"

ARCHIVE_NAME="hogman-dev-${TARGET}.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$SRV_ROOT/dev-latest/$ARCHIVE_NAME" -C "$BIN_STAGE" hogman-dev
VALID_SHA="$(sha256_hex "$SRV_ROOT/dev-latest/$ARCHIVE_NAME")"
printf '%s  %s\n' "$VALID_SHA" "$ARCHIVE_NAME" > "$SRV_ROOT/dev-latest/hogman-dev-SHA256SUMS"

# Secondary dev-* tag fixture
cp "$SRV_ROOT/dev-latest/$ARCHIVE_NAME" "$SRV_ROOT/dev-pr42/$ARCHIVE_NAME"
cp "$SRV_ROOT/dev-latest/hogman-dev-SHA256SUMS" "$SRV_ROOT/dev-pr42/hogman-dev-SHA256SUMS"

# Bad SHA-256 fixture
cp "$SRV_ROOT/dev-latest/$ARCHIVE_NAME" "$SRV_ROOT/dev-badsha/$ARCHIVE_NAME"
printf '%s  %s\n' "0000000000000000000000000000000000000000000000000000000000000000" "$ARCHIVE_NAME" \
  > "$SRV_ROOT/dev-badsha/hogman-dev-SHA256SUMS"

# Malicious archive fixture containing unexpected filename `hogman`
BADTAR_STAGE="$TMP/badtar-stage"
mkdir -p "$BADTAR_STAGE"
cp "$BIN_STAGE/hogman-dev" "$BADTAR_STAGE/hogman"
COPYFILE_DISABLE=1 tar -czf "$SRV_ROOT/dev-badtar/$ARCHIVE_NAME" -C "$BADTAR_STAGE" hogman
BADTAR_SHA="$(sha256_hex "$SRV_ROOT/dev-badtar/$ARCHIVE_NAME")"
printf '%s  %s\n' "$BADTAR_SHA" "$ARCHIVE_NAME" > "$SRV_ROOT/dev-badtar/hogman-dev-SHA256SUMS"

PORT_FILE="$TMP/port"
python3 -IB - "$SRV_ROOT" "$PORT_FILE" <<'PY' &
import functools, http.server, socketserver, sys
root, port_file = sys.argv[1], sys.argv[2]
class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
handler = functools.partial(QuietHandler, directory=root)
with socketserver.TCPServer(("127.0.0.1", 0), handler) as httpd:
    port = httpd.server_address[1]
    with open(port_file, "w", encoding="utf-8") as fh:
        fh.write(str(port))
    httpd.serve_forever()
PY
SERVER_PID=$!

for _ in $(seq 1 50); do
  [ -s "$PORT_FILE" ] && break
  sleep 0.05
done
[ -s "$PORT_FILE" ] || fail "local HTTP fixture server did not bind a port"
PORT="$(cat "$PORT_FILE")"
BASE_URL="http://127.0.0.1:${PORT}"

TEST_HOME="$TMP/home"
mkdir -p "$TEST_HOME/.hogman" "$TEST_HOME/.local/bin"
printf 'prod-sentinel\n' > "$TEST_HOME/.local/bin/hogman"
chmod 0755 "$TEST_HOME/.local/bin/hogman"

# Test 1: --check succeeds, warns about unsigned dev build, verifies SHA-256, and does NOT install.
out_check="$(
  HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" \
    bash "$INSTALL_DEV_SH" --check 2>&1
)" || fail "--check failed unexpectedly: $out_check"
grep -q "unsigned" <<<"$out_check" || fail "--check output missing unsigned warning"
grep -q "download integrity only" <<<"$out_check" || fail "--check output missing integrity-only warning"
[ ! -e "$TEST_HOME/.local/bin/hogman-dev" ] || fail "--check must not install hogman-dev"
pass "case 1: --check warns unsigned, verifies SHA-256, and leaves install dir untouched"

# Test 2: Full install installs ONLY ~/.local/bin/hogman-dev (0755) and preserves prod ~/.local/bin/hogman.
out_install="$(
  HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" \
    bash "$INSTALL_DEV_SH" 2>&1
)" || fail "default install failed: $out_install"
[ -x "$TEST_HOME/.local/bin/hogman-dev" ] || fail "hogman-dev was not installed executable"
got_ver="$("$TEST_HOME/.local/bin/hogman-dev" --version)"
grep -q "dev-client" <<<"$got_ver" || fail "installed hogman-dev --version unexpected: $got_ver"
[ "$(cat "$TEST_HOME/.local/bin/hogman")" = "prod-sentinel" ] || fail "prod hogman binary was modified!"
pass "case 2: default install writes ~/.local/bin/hogman-dev (0755) without touching prod hogman"

# Test 3: Explicit --tag dev-pr42 + HOGMAN_DEV_INSTALL_DIR installs into custom dir.
CUSTOM_DIR="$TMP/custom-bin"
HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" HOGMAN_DEV_INSTALL_DIR="$CUSTOM_DIR" \
  bash "$INSTALL_DEV_SH" --tag dev-pr42 >/dev/null 2>&1 \
  || fail "custom dir + --tag dev-pr42 install failed"
[ -x "$CUSTOM_DIR/hogman-dev" ] || fail "custom dir hogman-dev not installed"
pass "case 3: --tag dev-pr42 and HOGMAN_DEV_INSTALL_DIR succeed"

# Test 4: Non-dev-* tags MUST be rejected fail-closed.
for bad_tag in "latest" "v0.2.10" "v0.2.10-rc.1" "main" "dev-../v0.2.10" "dev-" ""; do
  if HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" \
      bash "$INSTALL_DEV_SH" --tag "$bad_tag" --check >/dev/null 2>&1; then
    fail "non-dev tag '$bad_tag' should have been rejected"
  fi
done
pass "case 4: non-dev-* tags rejected fail-closed"

# Test 5: Prod HOGMAN_STATE_DIR (~/.hogman, subpath, traversal, symlink) MUST be rejected fail-closed.
ln -s "$TEST_HOME/.hogman" "$TMP/link-to-prod-state"
for bad_state in \
  "$TEST_HOME/.hogman" \
  "$TEST_HOME/.hogman/sub" \
  "$TEST_HOME/.hogman-dev/../.hogman" \
  "$TMP/link-to-prod-state" \
  "$TMP/link-to-prod-state/sub" \
  "~/.hogman"
do
  if HOME="$TEST_HOME" HOGMAN_STATE_DIR="$bad_state" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" \
      bash "$INSTALL_DEV_SH" --check >/dev/null 2>&1; then
    fail "prod HOGMAN_STATE_DIR='$bad_state' should have been rejected"
  fi
done
# Isolated ~/.hogman-dev MUST be accepted.
HOME="$TEST_HOME" HOGMAN_STATE_DIR="$TEST_HOME/.hogman-dev" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" \
  bash "$INSTALL_DEV_SH" --check >/dev/null 2>&1 \
  || fail "HOGMAN_STATE_DIR=~/.hogman-dev should have been allowed"
pass "case 5: prod HOGMAN_STATE_DIR rejected fail-closed; ~/.hogman-dev allowed"

# Test 6: Target symlink resolving to prod `hogman` MUST be rejected fail-closed.
SYM_DIR="$TMP/sym-bin"
mkdir -p "$SYM_DIR"
printf 'prod-protected\n' > "$SYM_DIR/hogman"
ln -s "$SYM_DIR/hogman" "$SYM_DIR/hogman-dev"
if HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" HOGMAN_DEV_INSTALL_DIR="$SYM_DIR" \
    bash "$INSTALL_DEV_SH" >/dev/null 2>&1; then
  fail "symlink hogman-dev -> hogman should have been rejected"
fi
[ "$(cat "$SYM_DIR/hogman")" = "prod-protected" ] || fail "prod hogman target was overwritten via symlink"
pass "case 6: symlink target pointing to prod hogman rejected fail-closed"

# Test 7: Prod URL / /releases/latest / non-loopback http:// in HOGMAN_DEV_RELEASE_BASE_URL MUST fail closed.
for bad_url in \
  "https://hogman.network/install.sh" \
  "https://registry.hogman.network/releases/download" \
  "https://p.hogpen.network/releases/download" \
  "https://github.com/galderwood/hogman/releases/latest/download" \
  "http://example.com/releases/download"
do
  if HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$bad_url" \
      bash "$INSTALL_DEV_SH" --check >/dev/null 2>&1; then
    fail "forbidden HOGMAN_DEV_RELEASE_BASE_URL='$bad_url' should have been rejected"
  fi
done
pass "case 7: prod domains, /releases/latest, and non-loopback http:// rejected fail-closed"

# Test 8: SHA-256 mismatch MUST be rejected fail-closed before extraction/install.
BADSHA_DIR="$TMP/badsha-bin"
if HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" HOGMAN_DEV_INSTALL_DIR="$BADSHA_DIR" \
    bash "$INSTALL_DEV_SH" --tag dev-badsha >/dev/null 2>&1; then
  fail "SHA-256 mismatch archive should have been rejected"
fi
[ ! -e "$BADSHA_DIR/hogman-dev" ] || fail "failed SHA-256 install must not write hogman-dev"
pass "case 8: SHA-256 mismatch rejected fail-closed"

# Test 9: Archive containing `hogman` instead of `hogman-dev` MUST be rejected fail-closed.
BADTAR_DIR="$TMP/badtar-bin"
if HOME="$TEST_HOME" HOGMAN_DEV_RELEASE_BASE_URL="$BASE_URL" HOGMAN_DEV_INSTALL_DIR="$BADTAR_DIR" \
    bash "$INSTALL_DEV_SH" --tag dev-badtar >/dev/null 2>&1; then
  fail "archive containing 'hogman' instead of 'hogman-dev' should have been rejected"
fi
[ ! -e "$BADTAR_DIR/hogman" ] && [ ! -e "$BADTAR_DIR/hogman-dev" ] || fail "bad archive must not install any file"
pass "case 9: archive payload name check rejected non-hogman-dev entry fail-closed"

echo "PASS: all deploy/install-dev.sh offline verification tests passed"
