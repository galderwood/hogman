# Phase 5: Sealed sidecar E2E, hogman update / legacy migration / downgrade guard, and dave leave.

# Sealed sidecar E2E: real scratch hogman-sidecar container -> join --server --enroll-only --link-stdin
# -> share over mesh via :ro UDS -> network_mode: none bridge -> app -> docker kill PID 1
# -> restart on the exact same state volume and serve again.
step "Sealed server sidecar (enroll, serve, kill PID 1, restart)"
SIDECAR_IMG="hogman-sidecar-e2e:$$"
SIDECAR_STATE="hogman-e2e-state-$$"
SIDECAR_IN="hogman-e2e-in-$$"
SIDECAR_CTR="hogman-e2e-sidecar-$$"
BRIDGE_CTR="hogman-e2e-bridge-$$"
APP_CTR="hogman-e2e-app-$$"
OUTSIDE_NET="$(docker inspect "$(dc ps -q dave-server)" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | tr ' ' '\n' | grep -v '^hogman-test-acme$' | grep -v '^$' | head -n 1)"
mkdir -p "$WORK/sidecar-ca"
cp "$WORK/data/edge-trust/root.crt" "$WORK/sidecar-ca/root.crt"
cp "$ACME/bundle.crt" "$WORK/sidecar-ca/bundle.crt"
cat "$WORK/data/edge-trust/root.crt" "$ACME/bundle.crt" > "$WORK/sidecar-ca/combined.crt"
chmod 755 "$WORK/sidecar-ca" && chmod 644 "$WORK/sidecar-ca"/*.crt

if [ -f "$SRC/prebuilt/join/hogman-$(uname -s)-$(uname -m)" ] && [ -f "$REPO/core/join/Dockerfile.sidecar.prebuilt" ]; then
  mkdir -p "$WORK/sidecar-ctx"
  sidecar_arch="$(test_goarch)"
  sidecar_arch="${sidecar_arch:-amd64}"
  install -m 0755 "$SRC/prebuilt/join/hogman-$(uname -s)-$(uname -m)" "$WORK/sidecar-ctx/hogman-linux-$sidecar_arch"
  docker build -q -f "$REPO/core/join/Dockerfile.sidecar.prebuilt" -t "$SIDECAR_IMG" "$WORK/sidecar-ctx" >/dev/null
else
  docker build -q -f "$REPO/core/join/Dockerfile.sidecar" -t "$SIDECAR_IMG" "$REPO/core" >/dev/null
fi
docker volume create "$SIDECAR_STATE" >/dev/null
docker volume create "$SIDECAR_IN" >/dev/null
SEALED_LINK="$($H device key dave server | awk '/^link:/ {print $2}')"

ENROLL_CTR="$(docker create -i \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
  --network "$OUTSIDE_NET" \
  -v "$SIDECAR_STATE:/var/lib/hogman" \
  -v "$WORK/sidecar-ca:/sidecar-ca:ro" \
  -e SSL_CERT_FILE=/sidecar-ca/combined.crt \
  -e HOGMAN_ACME_CA_ROOT=/sidecar-ca/bundle.crt \
  -e HOGMAN_ACME_CA_URL=https://pebble:14000/dir \
  -e HOGMAN_ACME_RESOLVERS=hogman-run-cdns:53 \
  -e HOGMAN_ACME_PROPAGATION_DELAY=100ms \
  -e HOGMAN_ACME_PROPAGATION_TIMEOUT=30s \
  "$SIDECAR_IMG" join --server --no-console --no-service --enroll-only \
    --state-dir=/var/lib/hogman --control-ca=/sidecar-ca/root.crt --link-stdin)"
docker network connect hogman-test-acme "$ENROLL_CTR"
out="$(printf '%s\n' "$SEALED_LINK" | docker start -a -i "$ENROLL_CTR" 2>&1)"; rc=$?
docker rm -f "$ENROLL_CTR" >/dev/null 2>&1 || true
[ $rc = 0 ] || echo "$out" | sed 's/^/        | /'
check "sidecar join --server --enroll-only --link-stdin enrolls cleanly (exit $rc)" bash -c 'test "$1" = 0 && grep -q -- "Enrolled server on $3" <<<"$2"' _ "$rc" "$out" "$ZONE"

docker run -d --name "$BRIDGE_CTR" \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=4m,noexec,nosuid,nodev \
  -v "$SIDECAR_IN:/run/hogman-in" \
  "$SIDECAR_IMG" bridge --listen-unix=/run/hogman-in/app.sock --forward-tcp=127.0.0.1:8080 >/dev/null
retry 15 docker exec "$BRIDGE_CTR" /hogman bridge --check /run/hogman-in/app.sock

docker run -d --name "$APP_CTR" \
  --network "container:$BRIDGE_CTR" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
  caddy:2.11.9@sha256:4851e54a46b206517c574821bb5cc67f170d2156041e9fbc4c9193b45e84a75b \
  sh -c 'mkdir -p /tmp/www && printf "sealed sidecar ok" > /tmp/www/index.html && exec caddy file-server --listen 127.0.0.1:8080 --root /tmp/www' >/dev/null

start_live_sidecar() {
  docker rm -f "$SIDECAR_CTR" >/dev/null 2>&1 || true
  docker create --name "$SIDECAR_CTR" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --tmpfs /tmp:size=16m,noexec,nosuid,nodev \
    --network "$OUTSIDE_NET" \
    -v "$SIDECAR_STATE:/var/lib/hogman" \
    -v "$SIDECAR_IN:/run/hogman-in:ro" \
    -v "$WORK/sidecar-ca:/sidecar-ca:ro" \
    -e SSL_CERT_FILE=/sidecar-ca/combined.crt \
    -e HOGMAN_ACME_CA_ROOT=/sidecar-ca/bundle.crt \
    -e HOGMAN_ACME_CA_URL=https://pebble:14000/dir \
    -e HOGMAN_ACME_RESOLVERS=hogman-run-cdns:53 \
    -e HOGMAN_ACME_PROPAGATION_DELAY=100ms \
    -e HOGMAN_ACME_PROPAGATION_TIMEOUT=30s \
    "$SIDECAR_IMG" share sealed unix:///run/hogman-in/app.sock \
      --state-dir=/var/lib/hogman --control-ca=/sidecar-ca/root.crt >/dev/null
  docker network connect hogman-test-acme "$SIDECAR_CTR"
  docker start "$SIDECAR_CTR" >/dev/null
}

start_live_sidecar
check "members load https://sealed.$ZONE through scratch sidecar -> :ro UDS -> bridge -> app" retry 45 fetch sealed.$ZONE "sealed sidecar ok"

docker kill "$SIDECAR_CTR" >/dev/null 2>&1 || true
start_live_sidecar
check "... and after docker kill (stale PID 1), sidecar restarts on same state volume" retry 45 fetch sealed.$ZONE "sealed sidecar ok"
docker rm -f "$SIDECAR_CTR" "$APP_CTR" "$BRIDGE_CTR" >/dev/null 2>&1 || true
docker volume rm -f "$SIDECAR_STATE" "$SIDECAR_IN" >/dev/null 2>&1 || true
docker rmi -f "$SIDECAR_IMG" >/dev/null 2>&1 || true

out="$(join_tool dave-laptop update --pen "$ZONE" --dry-run 2>&1)"; rc=$?
check "hogman update --dry-run checks SHA256SUMS cleanly (exit $rc)" bash -c 'test "$1" = 0 && grep -q "already up to date" <<<"$2"' _ "$rc" "$out"
BEFORE_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
# Simulate an existing hogman-join install layout (stale canonical binary,
# legacy per-pen hogman-join copy, and a regular-file native-host copy).
run dave-laptop sh -c '
  cp "/dl/hogman-$(uname -s)-$(uname -m)" "/root/.config/hogman/'"$ZONE"'/hogman-join"
  cp "/dl/hogman-$(uname -s)-$(uname -m)" "/root/.config/hogman/bin/hogman-native-host"
  printf "#!/bin/sh\nexit 1\n" > "/root/.config/hogman/bin/.stale-join" && chmod 755 "/root/.config/hogman/bin/.stale-join" && mv "/root/.config/hogman/bin/.stale-join" "/root/.config/hogman/bin/hogman"
'
out="$(join_tool dave-laptop update --pen "$ZONE" 2>&1)"; rc=$?
[ $rc = 0 ] || echo "$out" | sed 's/^/        | /'
check "hogman update consolidates legacy hogman-join layout and restarts agent (exit $rc)" bash -c 'test "$1" = 0 && grep -q "Updated " <<<"$2"' _ "$rc" "$out"
AFTER_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
check "... restarted agent with a new process" test -n "$BEFORE_PID" -a -n "$AFTER_PID" -a "$BEFORE_PID" != "$AFTER_PID"
check "... and installed binary matches /join/dl exactly" run dave-laptop sh -c 'cmp -s "/root/.config/hogman/bin/hogman" "/dl/hogman-$(uname -s)-$(uname -m)"'
check "... and removed legacy per-pen hogman-join copy" run dave-laptop sh -c 'test ! -e "/root/.config/hogman/'"$ZONE"'/hogman-join"'
check "... and converted hogman-native-host into a symlink to hogman" run dave-laptop sh -c 'test -L "/root/.config/hogman/bin/hogman-native-host"'
check "... and restarted agent still loads alice.$ZONE" retry 20 alice_via

# I-10 E2E (1): a running legacy hogman-join agent holding the proxy port must
# be stopped cleanly when the new hogman client runs on the same pen (e.g. via /start).
run dave-laptop sh -c '
  pid="$(cat "/root/.config/hogman/'"$ZONE"'/agent.pid" 2>/dev/null || true)"
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  sleep 1
  cp "/dl/hogman-$(uname -s)-$(uname -m)" "/root/.config/hogman/'"$ZONE"'/hogman-join"
  rm -f "/root/.config/hogman/'"$ZONE"'/status.token"
  nohup "/root/.config/hogman/'"$ZONE"'/hogman-join" agent "/root/.config/hogman/'"$ZONE"'" >/root/.config/hogman/'"$ZONE"'/agent.log 2>&1 </dev/null &
'
retry 20 run dave-laptop sh -c 'test -s "/root/.config/hogman/'"$ZONE"'/agent.pid" && kill -0 "$(cat "/root/.config/hogman/'"$ZONE"'/agent.pid")" 2>/dev/null'
LEGACY_AGENT_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
out="$(join_tool dave-laptop join --no-system-proxy "$DAVE_LINK" 2>&1)"; rc=$?
[ $rc = 0 ] || echo "$out" | sed 's/^/        | /'
check "re-running hogman replaces a running legacy hogman-join agent on the same port (exit $rc)" bash -c 'test "$1" = 0 && grep -q "You'\''re in." <<<"$2"' _ "$rc" "$out"
NEW_AGENT_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
check "... replaced legacy agent PID ($LEGACY_AGENT_PID -> $NEW_AGENT_PID)" test -n "$LEGACY_AGENT_PID" -a -n "$NEW_AGENT_PID" -a "$LEGACY_AGENT_PID" != "$NEW_AGENT_PID"
check "... cleaned up legacy hogman-join copy after restart" run dave-laptop sh -c 'test ! -e "/root/.config/hogman/'"$ZONE"'/hogman-join"'
check "... and new agent loads alice.$ZONE" retry 20 alice_via

# I-10 E2E (2): two legacy pens where the first pen's server is unreachable and
# the second pen is healthy: `hogman update` must not stop at the dead pen, must
# skip the 60s online wait for it, and must still migrate the healthy pen.
DAVE_SRV_CID="$(dc ps -q dave-server)"
REL_FUTURE_VER="2099.01.01-bbbbbbb"
if [ -d "$SRC/prebuilt/test-bins/rel-2099" ]; then
  run dave-server mkdir -p "/tmp/rel/latest/download" "/tmp/rel/download/v${REL_FUTURE_VER}" "/tmp/rel/download/v2020.01.01"
  for relf in hogman-Linux-x86_64 hogman-SHA256SUMS hogman-SHA256SUMS.sig hogman-SHA256SUMS.mldsa87.sig; do
    docker cp "$SRC/prebuilt/test-bins/rel-2099/$relf" "$DAVE_SRV_CID:/tmp/rel/download/v${REL_FUTURE_VER}/$relf"
  done
else
  # Local non-prebuilt fallback: keep the served tag matched to /dl/SHA256SUMS's
  # signed '# hogman-release-version:' header when already stamped, or stamp (and
  # optionally re-sign via E2E_SIGNING_KEYS_DIR) with REL_FUTURE_VER so HGA-017
  # manifest version/serial checks stay aligned.
  dl_signed_ver="$(run dave-server awk '/^# hogman-release-version:[[:space:]]+/ { print $3; exit }' /dl/SHA256SUMS 2>/dev/null | tr -d '\r' || true)"
  if [ -n "$dl_signed_ver" ]; then
    REL_FUTURE_VER="$dl_signed_ver"
    run dave-server mkdir -p "/tmp/rel/latest/download" "/tmp/rel/download/v${REL_FUTURE_VER}" "/tmp/rel/download/v2020.01.01"
    run dave-server sh -c '
      cp /dl/SHA256SUMS "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS"
      cp /dl/SHA256SUMS.sig "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.sig"
      cp /dl/SHA256SUMS.mldsa87.sig "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.mldsa87.sig"
      cp /dl/hogman-* "/tmp/rel/download/v'"$REL_FUTURE_VER"'/"
    '
  else
    run dave-server mkdir -p "/tmp/rel/latest/download" "/tmp/rel/download/v${REL_FUTURE_VER}" "/tmp/rel/download/v2020.01.01"
    fallback_serial="$(( $(date -u +%s) + 1000 ))"
    fallback_dir="$WORK/rel-fallback"
    mkdir -p "$fallback_dir"
    run dave-server cat /dl/SHA256SUMS > "$fallback_dir/hogman-SHA256SUMS.raw"
    {
      printf '# hogman-release-version: %s\n' "$REL_FUTURE_VER"
      printf '# hogman-release-serial: %s\n' "$fallback_serial"
      awk '!/^[[:space:]]*#/' "$fallback_dir/hogman-SHA256SUMS.raw"
    } > "$fallback_dir/hogman-SHA256SUMS"
    if [ -n "${E2E_SIGNING_KEYS_DIR:-}" ] && [ -f "$E2E_SIGNING_KEYS_DIR/ed25519.key.pem" ] && [ -f "$E2E_SIGNING_KEYS_DIR/mldsa87.seed.pem" ]; then
      (cd "$REPO/core" && CGO_ENABLED=0 go run ./join/cmd/release-sig sign \
        --ed25519-key "$E2E_SIGNING_KEYS_DIR/ed25519.key.pem" \
        --mldsa87-key "$E2E_SIGNING_KEYS_DIR/mldsa87.seed.pem" \
        --version "$REL_FUTURE_VER" \
        --serial "$fallback_serial" \
        --in "$fallback_dir/hogman-SHA256SUMS")
      docker cp "$fallback_dir/hogman-SHA256SUMS.sig" "$DAVE_SRV_CID:/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS.sig"
      docker cp "$fallback_dir/hogman-SHA256SUMS.mldsa87.sig" "$DAVE_SRV_CID:/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS.mldsa87.sig"
    else
      run dave-server sh -c '
        [ -f /dl/SHA256SUMS.sig ] && cp /dl/SHA256SUMS.sig "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.sig" || true
        [ -f /dl/SHA256SUMS.mldsa87.sig ] && cp /dl/SHA256SUMS.mldsa87.sig "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.mldsa87.sig" || true
      '
    fi
    docker cp "$fallback_dir/hogman-SHA256SUMS" "$DAVE_SRV_CID:/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS"
    run dave-server sh -c 'cp /dl/hogman-* "/tmp/rel/download/v'"$REL_FUTURE_VER"'/"'
  fi
fi
docker exec -d "$DAVE_SRV_CID" sh -c '
  set -e
  printf "%s\n" "'"$REL_FUTURE_VER"'" > /tmp/rel/latest/download/latest
  cp /dl/SHA256SUMS /tmp/rel/download/v2020.01.01/hogman-SHA256SUMS
  cat > /tmp/rel/Caddyfile <<EOF
{
  auto_https disable_redirects
}
dave-server:8443 {
  tls internal
  root * /tmp/rel
  file_server
}
EOF
  caddy run --config /tmp/rel/Caddyfile >/tmp/rel/caddy.log 2>&1
'
retry 20 run dave-server test -s /data/caddy/pki/authorities/local/root.crt
run dave-server cat /data/caddy/pki/authorities/local/root.crt | docker exec -i "$(dc ps -q dave-laptop)" sh -c 'cat > /usr/local/share/ca-certificates/rel-ca.crt && update-ca-certificates >/dev/null 2>&1'

# Negative E2E guards: hogman update MUST fail closed when a newer release's
# signature is missing, corrupted, or the manifest is tampered.
run dave-server mv "/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS.mldsa87.sig" /tmp/rel/hogman-SHA256SUMS.mldsa87.sig.bak
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" "/dl/hogman-$(uname -s)-$(uname -m)" --no-open update --dry-run' 2>&1)"; rc=$?
run dave-server mv /tmp/rel/hogman-SHA256SUMS.mldsa87.sig.bak "/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS.mldsa87.sig"
check "hogman update refuses missing ML-DSA-87 signature on newer release (exit $rc)" bash -c 'test "$1" != 0 && grep -q "refusing unsigned update" <<<"$2"' _ "$rc" "$out"

run dave-server sh -c 'cp "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.sig" /tmp/rel/hogman-SHA256SUMS.sig.bak && dd if=/dev/zero of="/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS.sig" bs=64 count=1 2>/dev/null'
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" "/dl/hogman-$(uname -s)-$(uname -m)" --no-open update --dry-run' 2>&1)"; rc=$?
run dave-server mv /tmp/rel/hogman-SHA256SUMS.sig.bak "/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS.sig"
check "hogman update refuses forged Ed25519 signature on newer release (exit $rc)" bash -c 'test "$1" != 0 && grep -q "signature verification failed" <<<"$2"' _ "$rc" "$out"

run dave-server sh -c 'cp "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS" /tmp/rel/hogman-SHA256SUMS.bak && printf "# tampered\n" >> "/tmp/rel/download/v'"$REL_FUTURE_VER"'/hogman-SHA256SUMS"'
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" "/dl/hogman-$(uname -s)-$(uname -m)" --no-open update --dry-run' 2>&1)"; rc=$?
run dave-server mv /tmp/rel/hogman-SHA256SUMS.bak "/tmp/rel/download/v${REL_FUTURE_VER}/hogman-SHA256SUMS"
check "hogman update refuses tampered hogman-SHA256SUMS on newer release (exit $rc)" bash -c 'test "$1" != 0 && grep -q "signature verification failed" <<<"$2"' _ "$rc" "$out"

# Older unsigned latest release: hogman update compares versions first and exits 0 ("already up to date").
run dave-server sh -c 'printf "2020.01.01\n" > /tmp/rel/latest/download/latest'
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" "/dl/hogman-$(uname -s)-$(uname -m)" --no-open update --dry-run' 2>&1)"; rc=$?
run dave-server sh -c 'printf "%s\n" "'"$REL_FUTURE_VER"'" > /tmp/rel/latest/download/latest'
check "hogman update exits 0 (up to date) against older unsigned latest release (exit $rc)" bash -c 'test "$1" = 0 && grep -q "already up to date" <<<"$2"' _ "$rc" "$out"
BEFORE_MULTI_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
run dave-laptop sh -c '
  mkdir -p /root/.config/hogman/aaa-dead.example.test
  printf "{\"zone\":\"aaa-dead.example.test\",\"login_server\":\"https://127.0.0.1:1\",\"dns_server\":\"100.64.0.1\",\"hostname\":\"dead\",\"proxy_addr\":\"127.0.0.1:19999\"}\n" > /root/.config/hogman/aaa-dead.example.test/config.json
  cp "/dl/hogman-$(uname -s)-$(uname -m)" /root/.config/hogman/aaa-dead.example.test/hogman-join
  nohup /root/.config/hogman/aaa-dead.example.test/hogman-join agent /root/.config/hogman/aaa-dead.example.test >/root/.config/hogman/aaa-dead.example.test/agent.log 2>&1 </dev/null &
  cp "/dl/hogman-$(uname -s)-$(uname -m)" "/root/.config/hogman/'"$ZONE"'/hogman-join"
  cp "/dl/hogman-$(uname -s)-$(uname -m)" /tmp/hogman-i10 && chmod 0755 /tmp/hogman-i10
'
retry 20 run dave-laptop sh -c 'test -s /root/.config/hogman/aaa-dead.example.test/agent.pid && kill -0 "$(cat /root/.config/hogman/aaa-dead.example.test/agent.pid)" 2>/dev/null'
DEAD_OLD_PID="$(run dave-laptop cat /root/.config/hogman/aaa-dead.example.test/agent.pid 2>/dev/null | tr -d '\r')"
t0="$(date +%s)"
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" /tmp/hogman-i10 --no-open update' 2>&1)"; rc=$?
t_multi=$(( $(date +%s) - t0 ))
check "hogman update with one dead pen + one live pen reports failure (exit $rc, ${t_multi}s)" bash -c 'test "$1" != 0 && grep -q "hogman leave --force aaa-dead.example.test" <<<"$2"' _ "$rc" "$out"
check "... skipped the 60s wait on the unreachable pen (${t_multi}s < 45s)" test "$t_multi" -lt 45
check "... replaced dead pen old agent ($DEAD_OLD_PID) with live canonical hogman agent without waiting (B1)" retry 10 run dave-laptop sh -c 'pid="$(cat /root/.config/hogman/aaa-dead.example.test/agent.pid 2>/dev/null || true)"; test -n "$pid" && test "$pid" != "$1" && kill -0 "$pid" 2>/dev/null && test "$(readlink -f "/proc/$pid/exe" 2>/dev/null)" = "/root/.config/hogman/bin/hogman"' _ "$DEAD_OLD_PID"
AFTER_MULTI_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
check "... still migrated and restarted the healthy pen ($BEFORE_MULTI_PID -> $AFTER_MULTI_PID)" test -n "$BEFORE_MULTI_PID" -a -n "$AFTER_MULTI_PID" -a "$BEFORE_MULTI_PID" != "$AFTER_MULTI_PID"
check "... removed legacy hogman-join copy on BOTH pens" run dave-laptop sh -c 'test ! -e /root/.config/hogman/aaa-dead.example.test/hogman-join && test ! -e "/root/.config/hogman/'"$ZONE"'/hogman-join"'
check "... and healthy pen still loads alice.$ZONE" retry 20 alice_via
run dave-laptop sh -c 'pid="$(cat /root/.config/hogman/aaa-dead.example.test/agent.pid 2>/dev/null || true)"; [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf /root/.config/hogman/aaa-dead.example.test /tmp/hogman-i10'

# Anti-rollback E2E guard (HGA-017): after upgrading to REL_FUTURE_VER (higher
# signed release serial persisted in release_serial.json), attempting to update
# from the pen's older signed manifest MUST fail closed unless --allow-downgrade.
out="$(run dave-laptop /root/.config/hogman/bin/hogman --no-open update --pen "$ZONE" --dry-run 2>&1)"; rc=$?
check "hogman update refuses older signed pen manifest rollback (exit $rc)" bash -c 'test "$1" != 0 && grep -q "refusing release rollback" <<<"$2"' _ "$rc" "$out"

# Downgrade guard E2E (I-8 follow-up) + I-20 stale running-agent self-heal E2E.
DAVE_ARCH="$(run dave-laptop uname -m | tr -d '\r')"
case "$DAVE_ARCH" in x86_64|amd64) DAVE_GOARCH=amd64 ;; aarch64|arm64) DAVE_GOARCH=arm64 ;; *) DAVE_GOARCH=amd64 ;; esac
mkdir -p "$WORK/ver-bins"
if [ -f "$SRC/prebuilt/test-bins/hogman-old" ] && [ -f "$SRC/prebuilt/test-bins/hogman-new" ]; then
  install -m 0755 "$SRC/prebuilt/test-bins/hogman-old" "$WORK/ver-bins/hogman-old"
  install -m 0755 "$SRC/prebuilt/test-bins/hogman-new" "$WORK/ver-bins/hogman-new"
else
  JOIN_TS_TAGS="$(tr -d '\r\n' < "$REPO/core/join/build-tags.txt")"
  docker run --rm -v "$REPO/core:/src:ro" -v "$WORK/ver-bins:/out" -w /src \
    -v hogman-gomod:/go/pkg/mod -v hogman-gocache:/root/.cache/go-build \
    -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH="$DAVE_GOARCH" -e GOFLAGS="-buildvcs=false -tags=$JOIN_TS_TAGS" \
    golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d sh -c '
      set -e
      go build -trimpath -ldflags="-s -w -X main.version=2025.01.01-aaaaaaa" -o /out/hogman-old ./join
      go build -trimpath -ldflags="-s -w -X main.version=2099.01.01-bbbbbbb" -o /out/hogman-new ./join
    ' >/dev/null
fi
DAVE_CID="$(dc ps -q dave-laptop)"
docker cp "$WORK/ver-bins/hogman-old" "$DAVE_CID:/tmp/hogman-old"
docker cp "$WORK/ver-bins/hogman-new" "$DAVE_CID:/tmp/hogman-new"
run dave-laptop chmod 0755 /tmp/hogman-old /tmp/hogman-new

# I-20 E2E: canonical bin/hogman already matches the release, a deleted pen returns
# HTTP 404 from the front door, and the live pen's running agent is still on an
# older (then-deleted) binary. `hogman update` must NOT say "already up to date";
# it must skip the 404 pen's 60s wait and restart the live pen onto bin/hogman.
run dave-laptop sh -c '
  cp /tmp/hogman-old /tmp/hogman-stale-deleted && chmod 0755 /tmp/hogman-stale-deleted
  cp /tmp/hogman-old /tmp/hogman-i20 && chmod 0755 /tmp/hogman-i20
  pid="$(cat "/root/.config/hogman/'"$ZONE"'/agent.pid" 2>/dev/null || true)"
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  sleep 1
  nohup /tmp/hogman-stale-deleted agent "/root/.config/hogman/'"$ZONE"'" >/root/.config/hogman/'"$ZONE"'/agent.log 2>&1 </dev/null &
  mkdir -p /root/.config/hogman/aaa-gone.example.test
  printf "{\"zone\":\"aaa-gone.example.test\",\"login_server\":\"https://dave-server:8443/gone\",\"dns_server\":\"100.64.0.1\",\"hostname\":\"gone\",\"proxy_addr\":\"127.0.0.1:19998\"}\n" > /root/.config/hogman/aaa-gone.example.test/config.json
  printf "0\n" > /root/.config/hogman/aaa-gone.example.test/.updating
  nohup /tmp/hogman-old agent /root/.config/hogman/aaa-gone.example.test >/root/.config/hogman/aaa-gone.example.test/agent.log 2>&1 </dev/null &
'
retry 20 run dave-laptop sh -c 'test -s /root/.config/hogman/aaa-gone.example.test/agent.pid && kill -0 "$(cat /root/.config/hogman/aaa-gone.example.test/agent.pid)" 2>/dev/null'
retry 20 alice_via
run dave-laptop rm -f /tmp/hogman-stale-deleted
STALE_LIVE_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
t0="$(date +%s)"
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" /tmp/hogman-i20 --no-open update' 2>&1)"; rc=$?
t_i20=$(( $(date +%s) - t0 ))
check "I-20: update with 404 deleted pen + stale live agent does not say already up to date (exit $rc, ${t_i20}s)" bash -c 'test "$1" != 0 && ! grep -q "already up to date" <<<"$2" && grep -q "aaa-gone.example.test" <<<"$2"' _ "$rc" "$out"
check "... skipped 60s wait on HTTP 404 deleted pen (${t_i20}s < 45s)" test "$t_i20" -lt 45
HEALED_LIVE_PID="$(run dave-laptop cat "/root/.config/hogman/$ZONE/agent.pid" 2>/dev/null | tr -d '\r')"
check "... restarted live pen off deleted old binary onto canonical bin/hogman ($STALE_LIVE_PID -> $HEALED_LIVE_PID)" bash -c \
  'test -n "$1" && test -n "$2" && test "$1" != "$2"' _ "$STALE_LIVE_PID" "$HEALED_LIVE_PID"
check "... live pen agent now runs /root/.config/hogman/bin/hogman" run dave-laptop sh -c 'test "$(readlink -f "/proc/$1/exe" 2>/dev/null)" = "/root/.config/hogman/bin/hogman"' _ "$HEALED_LIVE_PID"
check "... and healed live pen still loads alice.$ZONE" retry 20 alice_via
run dave-laptop sh -c 'pid="$(cat /root/.config/hogman/aaa-gone.example.test/agent.pid 2>/dev/null || true)"; [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf /root/.config/hogman/aaa-gone.example.test'
out="$(run dave-laptop sh -c 'HOGMAN_RELEASE_BASE="https://dave-server:8443" /tmp/hogman-i20 --no-open update' 2>&1)"; rc=$?
check "... follow-up update with healthy current agent reports already up to date (exit $rc)" bash -c 'test "$1" = 0 && grep -q "already up to date" <<<"$2"' _ "$rc" "$out"
run dave-laptop sh -c 'rm -f /usr/local/share/ca-certificates/rel-ca.crt /tmp/hogman-i20 && update-ca-certificates --fresh >/dev/null 2>&1'

run dave-laptop sh -c 'cp /tmp/hogman-old /root/.config/hogman/bin/hogman.tmp && mv -f /root/.config/hogman/bin/hogman.tmp /root/.config/hogman/bin/hogman'
out="$(run dave-laptop /tmp/hogman-new --no-open join "$DAVE_LINK" 2>&1)"; rc=$?
check "newer-dated client upgrades older shared binary (exit $rc)" test "$rc" = 0
check "... shared binary now reports 2099.01.01-bbbbbbb" match '2099\.01\.01-bbbbbbb' run dave-laptop /root/.config/hogman/bin/hogman --version
NEW_BIN_SUM="$(run dave-laptop sha256sum /root/.config/hogman/bin/hogman | awk '{print $1}')"
out="$(run dave-laptop /tmp/hogman-old --no-open join "$DAVE_LINK" 2>&1)"; rc=$?
check "older-dated client does not downgrade newer shared binary (exit $rc)" bash -c 'test "$1" = 0 && grep -q "keeping newer shared binary" <<<"$2"' _ "$rc" "$out"
check "... shared binary version stays 2099.01.01-bbbbbbb" match '2099\.01\.01-bbbbbbb' run dave-laptop /root/.config/hogman/bin/hogman --version
check "... shared binary hash is unchanged" test "$(run dave-laptop sha256sum /root/.config/hogman/bin/hogman | awk '{print $1}')" = "$NEW_BIN_SUM"
run dave-laptop sh -c 'cp "/dl/hogman-$(uname -s)-$(uname -m)" /root/.config/hogman/bin/hogman.tmp && mv -f /root/.config/hogman/bin/hogman.tmp /root/.config/hogman/bin/hogman && rm -f /tmp/hogman-old /tmp/hogman-new /root/.config/hogman/release_serial.json'

out="$(join_tool dave-laptop leave "$DAVE_LINK" 2>&1)"; rc=$?
[ $rc = 0 ] || echo "$out" | sed 's/^/        | /'
check "leave works (exit $rc)" grep -q "Left $ZONE" <<<"$out"
check "... and removed dave's laptop from his devices" grep -q "removed this computer from your devices" <<<"$out"
dave_laptop_gone() { local out; out="$($H device list)" || return 1; [ -z "$(awk '$2 == "dave" && $4 == "dave-laptop"' <<<"$out")" ]; }
check "... so it's no longer listed" retry 10 dave_laptop_gone
gone() { ! run dave-laptop test -e "/root/.config/hogman/$ZONE"; }
check "leave removed the connection and its settings" gone
proxy_closed() { ! run dave-laptop curl -s -m3 -o /dev/null "http://$PROXY/status"; }
check "the proxy is no longer running" retry 10 proxy_closed

