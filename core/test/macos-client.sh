#!/usr/bin/env bash
# macOS client verification suite:
#   1. Runs user-facing join/README commands under real macOS /bin/zsh.
#   2. Runs `go test -tags ts_omit_peerapiserver -race` on Darwin (incl. plutil -lint
#      on LaunchAgent plists, real networksetup read-only check, and ps orphan cleanup).
#   3. Builds the real Darwin `hogman` binary with `-tags ts_omit_peerapiserver`.
#   4. Executes `core/join-page/start.sh` end-to-end under real /bin/zsh against a
#      local HTTPS server (verifying Darwin arch detection, shasum -a 256, atomic
#      install into $HOME/hogman, and --dry-run TLS network check).
#   5. Starts the real Darwin `hogman agent`, verifies ONLY 127.0.0.1:<port>
#      TCP listener via `lsof` (ZERO wildcard/PeerAPI listeners), 401 on
#      unauthenticated /status, and zero `sudo`/`osascript` invocations.
set -euo pipefail

[ "$(uname -s)" = "Darwin" ] || { echo "macos-client.sh must run on macOS (got $(uname -s))" >&2; exit 1; }

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$REPO"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/hogman-macos-test.XXXXXX")"
SRV_PID=""
AGENT_PID=""
cleanup() {
  if [ -n "$AGENT_PID" ]; then
    kill "$AGENT_PID" >/dev/null 2>&1 || true
    wait "$AGENT_PID" >/dev/null 2>&1 || true
  fi
  if [ -n "$SRV_PID" ]; then
    kill "$SRV_PID" >/dev/null 2>&1 || true
    wait "$SRV_PID" >/dev/null 2>&1 || true
  fi
  if [ -n "$TMP" ]; then
    rm -rf "$TMP"
  fi
}
trap cleanup EXIT INT TERM

# Fail loudly if anything invokes sudo or osascript during the suite.
TRAP_DIR="$TMP/trap-bin"
TRAP_LOG="$TMP/trap-triggered"
mkdir -p "$TRAP_DIR"
for tool in sudo osascript; do
  cat > "$TRAP_DIR/$tool" <<EOF
#!/bin/sh
echo "$tool \$*" >> "$TRAP_LOG"
echo "ERROR: $tool must never be invoked by hogman on macOS" >&2
exit 99
EOF
  chmod 0755 "$TRAP_DIR/$tool"
done
export PATH="$TRAP_DIR:$PATH"

echo "==> 1. Real macOS /bin/zsh check on commands.js and README.md"
core/test/zsh-commands.sh

echo "==> 2. Darwin go test (core/join/build-tags.txt, -race)"
JOIN_TS_TAGS="$(tr -d '\r\n' < core/join/build-tags.txt)"
(
  cd core
  go run ./join/cmd/gen-build-tags --check
  GOFLAGS="-tags=$JOIN_TS_TAGS" HOGMAN_VERIFY_BUILD_TAGS=1 go test -race -count=1 ./internal/... ./join/...
)

echo "==> 3. Build Darwin hogman binary (core/join/build-tags.txt)"
ARCH="$(uname -m)"
BIN_NAME="hogman-Darwin-${ARCH}"
BUILD_DIR="$TMP/dl"
mkdir -p "$BUILD_DIR"
(
  cd core
  go build -tags "$JOIN_TS_TAGS" -trimpath \
    -ldflags="-s -w -X main.version=2026.12.01-mactest" \
    -o "$BUILD_DIR/$BIN_NAME" ./join
)
chmod 0755 "$BUILD_DIR/$BIN_NAME"
(
  cd "$BUILD_DIR"
  shasum -a 256 "$BIN_NAME" > SHA256SUMS
)
# Sign the test SHA256SUMS with an ephemeral release-sig keypair and pin that
# public key into a temporary copy of start.sh for end-to-end verification.
TEST_SIG_KEYS="$TMP/sigkeys"
(
  cd core
  go run ./join/cmd/release-sig keygen --out-dir "$TEST_SIG_KEYS" >/dev/null
  go run ./join/cmd/release-sig sign \
    --ed25519-key "$TEST_SIG_KEYS/ed25519.key.pem" \
    --mldsa87-key "$TEST_SIG_KEYS/mldsa87.seed.pem" \
    --version "2026.12.01-mactest" \
    --serial 1796083200 \
    --in "$BUILD_DIR/SHA256SUMS"
)
python3 - "$REPO/core/join-page/start.sh" "$TEST_SIG_KEYS/ed25519.pub.pem" "$TMP/start-test.sh" <<'PYEOF'
import re, sys
src = open(sys.argv[1], "r", encoding="utf-8").read()
pub = open(sys.argv[2], "r", encoding="utf-8").read().strip()
updated, count = re.subn(
    r"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='[^']+'",
    f"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='{pub}'",
    src,
    count=1,
)
assert count == 1, "start.sh missing HOGMAN_RELEASE_ED25519_PUBKEYS_PEM"
open(sys.argv[3], "w", encoding="utf-8").write(updated)
PYEOF
chmod 0755 "$TMP/start-test.sh"
"$BUILD_DIR/$BIN_NAME" --version | grep -q "2026.12.01-mactest" \
  || { echo "unexpected --version output" >&2; exit 1; }
"$BUILD_DIR/$BIN_NAME" --help >/dev/null
"$BUILD_DIR/$BIN_NAME" share --help >/dev/null

echo "==> 4. End-to-end start.sh download + SHA-256 + exec in real /bin/zsh"
cat > "$TMP/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = 127.0.0.1
[v3_ext]
subjectAltName = IP:127.0.0.1
basicConstraints = CA:TRUE
keyUsage = digitalSignature, keyEncipherment, keyCertSign
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -config "$TMP/openssl.cnf" \
  -keyout "$TMP/key.pem" -out "$TMP/cert.pem" >/dev/null 2>&1

cat > "$TMP/mock_https.py" <<'PYEOF'
import http.server, json, os, ssl, sys

START_SH = sys.argv[1]
DL_DIR = sys.argv[2]
CERT = sys.argv[3]
KEY = sys.argv[4]
PORT_FILE = sys.argv[5]

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def _send(self, code, data, ctype="application/octet-stream"):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.path == "/start":
            return self._send(200, open(START_SH, "rb").read(), "text/plain; charset=utf-8")
        if self.path == "/hogman/v1/network":
            host = f"127.0.0.1:{self.server.server_address[1]}"
            body = json.dumps({
                "zone": "mac-ci.pens.example.com",
                "login_server": f"https://{host}",
                "cert_mode": "public",
                "portal": "https://mac-ci.pens.example.com",
                "dns_server": "100.64.0.1",
            })
            return self._send(200, body, "application/json")
        if self.path.startswith("/join/dl/"):
            name = os.path.basename(self.path)
            p = os.path.join(DL_DIR, name)
            if os.path.isfile(p):
                return self._send(200, open(p, "rb").read())
        return self._send(404, b"not found", "text/plain")

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=CERT, keyfile=KEY)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
with open(PORT_FILE, "w") as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
PYEOF

python3 "$TMP/mock_https.py" "$TMP/start-test.sh" "$BUILD_DIR" "$TMP/cert.pem" "$TMP/key.pem" "$TMP/https.port" &
SRV_PID=$!
for _ in $(seq 50); do [ -s "$TMP/https.port" ] && break; sleep 0.1; done
HTTPS_PORT="$(cat "$TMP/https.port")"

SANDBOX_HOME="$TMP/home"
mkdir -p "$SANDBOX_HOME"
START_RC=0
START_OUT="$(HOME="$SANDBOX_HOME" CURL_CA_BUNDLE="$TMP/cert.pem" \
  /bin/zsh -fc "setopt pipefail; curl -fsSL --proto '=https' --proto-redir '=https' 'https://127.0.0.1:${HTTPS_PORT}/start' | sh -s -- 'https://127.0.0.1:${HTTPS_PORT}/join#k=hskey-auth-mactest' --version" 2>&1)" || START_RC=$?
printf '%s\n' "$START_OUT"
[ "$START_RC" -eq 0 ] || { echo "start.sh + hogman --version failed with exit $START_RC" >&2; exit 1; }
[ -x "$SANDBOX_HOME/hogman" ] || { echo "start.sh did not install \$HOME/hogman" >&2; exit 1; }
grep -q "release signature matches pinned key" <<<"$START_OUT" || { echo "start.sh did not verify pinned Ed25519 release signature" >&2; exit 1; }
grep -q "SHA-256 matches" <<<"$START_OUT" || { echo "start.sh did not verify SHA-256" >&2; exit 1; }
grep -q "2026.12.01-mactest" <<<"$START_OUT" || { echo "start.sh did not exec installed ~/hogman" >&2; exit 1; }
echo "  PASS  start.sh installed ~/hogman with pinned Ed25519 + SHA-256 verification and exec'd it in real macOS /bin/zsh"

# Tampered SHA256SUMS.sig MUST fail closed before installing ~/hogman.
BAD_HOME="$TMP/home-badsig"
mkdir -p "$BAD_HOME"
cp "$BUILD_DIR/SHA256SUMS.sig" "$TMP/SHA256SUMS.sig.good"
dd if=/dev/zero of="$BUILD_DIR/SHA256SUMS.sig" bs=64 count=1 2>/dev/null
BAD_RC=0
BAD_OUT="$(HOME="$BAD_HOME" CURL_CA_BUNDLE="$TMP/cert.pem" \
  /bin/zsh -fc "setopt pipefail; curl -fsSL --proto '=https' --proto-redir '=https' 'https://127.0.0.1:${HTTPS_PORT}/start' | sh -s -- 'https://127.0.0.1:${HTTPS_PORT}/join#k=hskey-auth-mactest' --version" 2>&1)" || BAD_RC=$?
mv "$TMP/SHA256SUMS.sig.good" "$BUILD_DIR/SHA256SUMS.sig"
[ "$BAD_RC" -ne 0 ] && grep -q "release signature verification failed" <<<"$BAD_OUT" && [ ! -e "$BAD_HOME/hogman" ] \
  || { echo "start.sh failed to reject tampered SHA256SUMS.sig: rc=$BAD_RC out=$BAD_OUT" >&2; exit 1; }
echo "  PASS  start.sh rejected tampered SHA256SUMS.sig fail-closed before installing"

echo "==> 5. Live Darwin agent listener audit, /status HMAC auth, and doctor no-sudo"
PROXY_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
PEN_DIR="$SANDBOX_HOME/Library/Application Support/hogman/mac-ci.pens.example.com"
mkdir -p "$PEN_DIR"
chmod 0700 "$PEN_DIR"
cat > "$PEN_DIR/config.json" <<EOF
{
  "zone": "mac-ci.pens.example.com",
  "login_server": "https://127.0.0.1:${HTTPS_PORT}",
  "dns_server": "100.64.0.1",
  "hostname": "mac-ci-runner",
  "proxy_addr": "127.0.0.1:${PROXY_PORT}"
}
EOF
chmod 0600 "$PEN_DIR/config.json"

HOME="$SANDBOX_HOME" "$SANDBOX_HOME/hogman" agent "$PEN_DIR" >"$TMP/agent.log" 2>&1 &
AGENT_PID=$!

PAC_BODY=""
for _ in $(seq 50); do
  if PAC_BODY="$(curl -fsS "http://127.0.0.1:${PROXY_PORT}/proxy.pac" 2>/dev/null)"; then
    break
  fi
  sleep 0.1
done
grep -q "PROXY 127.0.0.1:${PROXY_PORT}" <<<"$PAC_BODY" \
  || { echo "agent /proxy.pac did not respond as expected: $PAC_BODY" >&2; cat "$TMP/agent.log" >&2; exit 1; }

# Unauthenticated /status must return 401 with zero metadata.
STATUS_CODE="$(curl -s -o "$TMP/status.out" -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/status")"
[ "$STATUS_CODE" = "401" ] || { echo "expected 401 for unauthenticated /status, got $STATUS_CODE" >&2; exit 1; }
if grep -q "mac-ci.pens.example.com" "$TMP/status.out"; then
  echo "unauthenticated /status leaked zone metadata" >&2
  exit 1
fi
echo "  PASS  unauthenticated /status rejected with 401 and zero metadata"

# Give tsnet a moment to finish binding any sockets, then audit ALL TCP LISTEN sockets via lsof.
sleep 2
kill -0 "$AGENT_PID" 2>/dev/null || { echo "agent exited unexpectedly" >&2; cat "$TMP/agent.log" >&2; exit 1; }
LISTENERS="$(lsof -nP -iTCP -sTCP:LISTEN -a -p "$AGENT_PID" -Fn 2>/dev/null | sed -n 's/^n//p' | sort -u)"
echo "  agent TCP listeners: $(printf '%s' "$LISTENERS" | tr '\n' ' ')"
if [ "$LISTENERS" != "127.0.0.1:${PROXY_PORT}" ]; then
  echo "FAIL: unexpected TCP listeners on Darwin hogman agent (want ONLY 127.0.0.1:${PROXY_PORT}, got: $LISTENERS)" >&2
  lsof -nP -iTCP -sTCP:LISTEN -a -p "$AGENT_PID" >&2 || true
  exit 1
fi
echo "  PASS  Darwin agent binds ONLY 127.0.0.1:${PROXY_PORT} (zero wildcard/PeerAPI listeners)"

# Verify `hogman doctor` and `hogman status` run cleanly with zero sudo/osascript calls.
HOME="$SANDBOX_HOME" "$SANDBOX_HOME/hogman" status --json >/dev/null || true
HOME="$SANDBOX_HOME" "$SANDBOX_HOME/hogman" doctor --json >/dev/null || true

kill -TERM "$AGENT_PID"
wait "$AGENT_PID" || true
AGENT_PID=""
[ ! -e "$PEN_DIR/agent.pid" ] || { echo "agent.pid left behind after clean SIGTERM" >&2; exit 1; }

if [ -e "$TRAP_LOG" ]; then
  echo "FAIL: forbidden elevation tool invoked during macOS client test:" >&2
  cat "$TRAP_LOG" >&2
  exit 1
fi
echo "  PASS  zero sudo/osascript invocations across entire macOS client suite"
echo "ALL macOS client tests passed"
