#!/usr/bin/env bash
# Live Docker check for the 3-container sealed Hogman server topology:
#   sidecar (egress net, :ro socket) -> bridge (network_mode: none) -> app (service:bridge, lo only)
#
# Verifies:
#   1. The docker-compose.yml in docs/sealed-server.md passes `docker compose config -q`.
#   2. Scratch hogman-sidecar image builds for the host architecture (not hardcoded amd64)
#      and initializes named volumes with UID 65532:65532 and mode 0700.
#   3. App container has zero internet / cloud-metadata routes (1.1.1.1 and 169.254.169.254 fail).
#   4. A separate container mounting the ingress volume :ro reaches app:8080 through hogman-bridge.
#   5. Recreating hogman-bridge + app recovers cleanly while the :ro sidecar stays untouched.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=/dev/null
. "$ROOT/core/test/lib.sh"

IMG="${SIDECAR_PREBUILT_IMG:-hogman-sidecar-test:$$}"
VOL="hogman-sidecar-in-$$"
BRIDGE="hogman-bridge-test-$$"
APP="hogman-app-test-$$"
PROBE="hogman-probe-test-$$"
ALPINE_IMG="alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"
CADDY_IMG="caddy:2.11.9@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b"
NETSHOOT_IMG="nicolaka/netshoot:v0.14@sha256:7f08c4aff13ff61a35d30e30c5c1ea8396eac6ab4ce19fd02d5a4b3b5d0d09a2"
TMP_COMPOSE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sealed-compose.XXXXXX")"

cleanup() {
  docker rm -f "$PROBE" "$APP" "$BRIDGE" >/dev/null 2>&1 || true
  docker volume rm -f "$VOL" >/dev/null 2>&1 || true
  if [ -z "${SIDECAR_PREBUILT_IMG:-}" ]; then
    docker rmi -f "$IMG" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_COMPOSE_DIR"
}
trap cleanup EXIT

echo "• Validating docker-compose.yml examples in docs/sealed-server.md..."
awk -v dir="$TMP_COMPOSE_DIR" '
  /^```yaml$/ { in_block=1; idx++; buf=""; next }
  /^```$/ && in_block {
    in_block=0
    if (buf ~ /(^|\n)services:/) {
      out = sprintf("%s/compose-%02d.yml", dir, idx)
      printf "%s", buf > out
      close(out)
    }
    next
  }
  in_block { buf = buf $0 "\n" }
' "$ROOT/docs/sealed-server.md"
compose_checked=0
dummy_sidecar="ghcr.io/galderwood/hogman-sidecar:v2026.01.01-0000000@sha256:0000000000000000000000000000000000000000000000000000000000000000"
for f in "$TMP_COMPOSE_DIR"/compose-*.yml; do
  [ -s "$f" ] || continue
  HOGMAN_SIDECAR_IMAGE="$dummy_sidecar" docker compose -f "$f" config -q
  if [ "$compose_checked" -eq 0 ]; then
    env -u HOGMAN_SIDECAR_IMAGE docker compose -f "$f" config -q
  fi
  compose_checked=$((compose_checked + 1))
done
[ "$compose_checked" -ge 2 ] || { echo "expected at least 2 compose blocks in docs/sealed-server.md, checked $compose_checked" >&2; exit 1; }
grep -q "join --server --no-console --no-service --enroll-only" "$ROOT/docs/sealed-server.md" || {
  echo "docs/sealed-server.md must document 'join --server --no-console --no-service --enroll-only' enrollment" >&2
  exit 1
}
if grep -B2 -A2 -- "--enroll-only" "$ROOT/docs/sealed-server.md" | grep -qE '^[[:space:]]*share '; then
  echo "docs/sealed-server.md must not document legacy 'share ... --enroll-only' enrollment" >&2
  exit 1
fi
echo "✓ docs/sealed-server.md compose configs and enrollment commands valid ($compose_checked blocks)"

if [ -z "${SIDECAR_PREBUILT_IMG:-}" ]; then
  echo "• Building scratch hogman-sidecar image..."
  docker build -q -f "$ROOT/core/join/Dockerfile.sidecar" -t "$IMG" "$ROOT/core" >/dev/null
else
  echo "• Using prebuilt hogman-sidecar image ($IMG)..."
fi

want_arch="$(test_goarch)"
want_arch="${want_arch:-amd64}"
got_ver="$(docker run --rm "$IMG" --version)"
grep -q "linux/$want_arch" <<<"$got_ver" || {
  echo "expected linux/$want_arch binary, got: $got_ver" >&2
  exit 1
}
echo "✓ Image binary architecture matches host ($got_ver)"

img_user="$(docker inspect -f '{{.Config.User}}' "$IMG")"
test "$img_user" = "65532:65532" || {
  echo "expected non-root image User 65532:65532, got: $img_user" >&2
  exit 1
}
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$IMG" | grep -qx 'HOGMAN_DISABLE_NETNS=1' || {
  echo "expected HOGMAN_DISABLE_NETNS=1 in sidecar image environment" >&2
  exit 1
}
if docker run --rm --entrypoint /bin/sh "$IMG" -c true >/dev/null 2>&1; then
  echo "UNEXPECTED SUCCESS executing /bin/sh in scratch sidecar image" >&2
  exit 1
fi
echo "✓ Sidecar image runs as 65532:65532 with HOGMAN_DISABLE_NETNS=1 and no shell"

echo "• Creating empty ingress volume (Docker initializes UID 65532 mode 0700 from image)..."
docker volume create "$VOL" >/dev/null

echo "• Pulling runtime test images..."
pull_retry "$CADDY_IMG"
pull_retry "$ALPINE_IMG"
pull_retry "$NETSHOOT_IMG"

start_bridge_and_app() {
  docker rm -f "$APP" "$BRIDGE" >/dev/null 2>&1 || true
  docker run -d --name "$BRIDGE" \
    --network none \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --tmpfs /tmp:size=4m,noexec,nosuid,nodev \
    -v "$VOL:/run/hogman-in" \
    "$IMG" bridge --listen-unix=/run/hogman-in/app.sock --forward-tcp=127.0.0.1:8080 >/dev/null

  for _ in $(seq 1 20); do
    if docker exec "$BRIDGE" /hogman bridge --check /run/hogman-in/app.sock >/dev/null 2>&1; then
      break
    fi
    sleep 0.25
  done
  docker exec "$BRIDGE" /hogman bridge --check /run/hogman-in/app.sock

  docker run -d --name "$APP" \
    --network "container:$BRIDGE" \
    --read-only \
    --cap-drop ALL \
    --security-opt no-new-privileges:true \
    --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
    "$CADDY_IMG" sh -c 'mkdir -p /tmp/www && printf "sealed-app-ok" > /tmp/www/index.html && exec caddy file-server --listen 127.0.0.1:8080 --root /tmp/www' >/dev/null
  sleep 0.5
}

start_bridge_and_app

echo "• Verifying volume ownership/mode (65532:65532 700)..."
vol_stat="$(docker run --rm -v "$VOL:/run/hogman-in:ro" "$ALPINE_IMG" stat -c '%u:%g %a' /run/hogman-in)"
test "$vol_stat" = "65532:65532 700" || {
  echo "unexpected volume stat: $vol_stat (want 65532:65532 700)" >&2
  exit 1
}
echo "✓ Named volume initialized as 65532:65532 0700"

echo "• Checking zero-egress isolation inside app container..."
if docker exec "$APP" sh -c 'nc -z -w 2 1.1.1.1 443' >/dev/null 2>&1; then
  echo "UNEXPECTED SUCCESS connecting to 1.1.1.1:443 from sealed app" >&2
  exit 1
fi
if docker exec "$APP" sh -c 'nc -z -w 2 169.254.169.254 80' >/dev/null 2>&1; then
  echo "UNEXPECTED SUCCESS connecting to 169.254.169.254:80 from sealed app" >&2
  exit 1
fi
echo "✓ Zero-egress check passed (1.1.1.1 and 169.254.169.254 unreachable)"

echo "• Starting persistent sidecar-role probe with :ro ingress mount (UID 65532)..."
docker run -d --name "$PROBE" \
  --user 65532:65532 \
  -v "$VOL:/run/hogman-in:ro" \
  --entrypoint sleep \
  "$NETSHOOT_IMG" 120 >/dev/null

probe_http() {
  local body
  body="$(docker exec "$PROBE" curl -sf -m 5 --unix-socket /run/hogman-in/app.sock -H "Host: lab.example" http://localhost/)"
  grep -q "sealed-app-ok" <<<"$body"
}

probe_http
echo "✓ Initial :ro UDS -> bridge -> sealed app check passed"

echo "• Testing bridge + app recreation while :ro sidecar stays running..."
start_bridge_and_app
probe_http
echo "✓ Bridge restart recovery passed"
