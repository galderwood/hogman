#!/usr/bin/env bash
# Check that compose.yaml runs a public-certificate pen as intended: no step-ca,
# no privileged core-mesh or portal Caddy containers, registrar embeds
# tsnet + DNS + portal unprivileged/read-only/cap_drop ALL, and only registrar
# sees challenge-dns and home TLS.
set -euo pipefail
cd "$(dirname "$0")/.."
export ZONE=bobo.pens.hogman.network PUBLIC_HOST=bobo.gate.hogman.network NETWORK=bobo HOGMAN_UID=65532 HOGMAN_GID=65532
cfg="$(docker compose -p check -f compose.yaml config --format json)"
fail() { echo "FAIL: $*" >&2; exit 1; }
svcs="$(jq -r '.services | keys[]' <<<"$cfg")"
grep -qx step-ca <<<"$svcs" && fail "step-ca would start"
grep -qx core-mesh <<<"$svcs" && fail "core-mesh should be folded into registrar"
grep -qx portal <<<"$svcs" && fail "portal Caddy should be folded into registrar"
jq -e '.services.registrar.read_only == true' <<<"$cfg" >/dev/null || fail "registrar must be read_only"
jq -e '.services.registrar.cap_drop == ["ALL"] and ((.services.registrar.cap_add // []) | length) == 0' <<<"$cfg" >/dev/null || fail "registrar must drop ALL caps and add none"
jq -e '((.services.registrar.devices // []) | length) == 0' <<<"$cfg" >/dev/null || fail "registrar must not mount /dev/net/tun or any devices"
jq -e '.services.registrar.environment.TSNET_STATE_DIR == "/var/lib/registrar/tsnet"' <<<"$cfg" >/dev/null || fail "registrar missing TSNET_STATE_DIR"
jq -e '.services.registrar.environment.PORTAL_DIR == "/srv/portal"' <<<"$cfg" >/dev/null || fail "registrar missing PORTAL_DIR"
jq -e '.services.registrar.environment.CHALLENGE_DNS_URL == "unix:///run/hogman-acme/api.sock"' <<<"$cfg" >/dev/null || fail "registrar missing CHALLENGE_DNS_URL"
jq -e '.services.registrar.environment.HOME_TLS_DIR == "/home-tls"' <<<"$cfg" >/dev/null || fail "registrar missing HOME_TLS_DIR"
jq -e '.services.registrar.healthcheck.test | index("health")' <<<"$cfg" >/dev/null || fail "registrar has no health check"
mounts() { jq -r --arg s "$1" '.services[$s].volumes[]?.target' <<<"$cfg"; }
for s in $svcs; do
  for t in /run/hogman-acme /home-tls /run/caddy-admin /run/hogman-api; do
    if mounts "$s" | grep -qx "$t"; then
      case "$s:$t" in
        registrar:/run/hogman-acme|registrar:/home-tls) ;;
        *) fail "$s can see $t" ;;
      esac
    fi
  done
  mounts "$s" | grep -qx /pki && fail "$s still mounts /pki"
done
for s in $svcs; do
  jq -e --arg s "$s" '(.services[$s].cpus // 0) > 0 and .services[$s].cpu_shares == 256' <<<"$cfg" >/dev/null \
    || fail "$s must set cpus > 0 and cpu_shares: 256"
done
# Verify front-door overlay leaves only 2 active services (headscale + registrar).
front_cfg="$(docker compose -p check -f compose.yaml -f compose.front.yaml config --format json)"
front_svcs="$(jq -r '.services | keys | sort | join(",")' <<<"$front_cfg")"
[ "$front_svcs" = "headscale,registrar" ] || fail "front-door pen services = [$front_svcs], want [headscale,registrar]"
echo "public-certificate pen compose: ok"

# Verify every shipped Dockerfile FROM and Compose image is explicitly pinned
# by immutable @sha256 digest (no untagged or :latest images).
REPO="$(cd .. && pwd)"
shipped_from() {
  awk '
    FNR == 1 { split("", stages) }
    tolower($1) == "from" {
      i = 2
      while (i <= NF && substr($i, 1, 2) == "--") i++
      if (i > NF) next
      img = $i
      if (tolower(img) != "scratch" && !(tolower(img) in stages)) print img
      if ((i + 2) <= NF && tolower($(i + 1)) == "as") stages[tolower($(i + 2))] = 1
    }
  ' "$@"
}
expected_all="$(
  {
    jq -r '.services[].image // empty' <<<"$cfg" | grep -v '^hogman/'
    shipped_from \
      "$REPO/core/registrar/Dockerfile" \
      "$REPO/core/registrar/Dockerfile.prebuilt" \
      "$REPO/core/join/Dockerfile" \
      "$REPO/core/join/Dockerfile.sidecar" \
      "$REPO/core/join/Dockerfile.sidecar.prebuilt"
  } | sort -u
)"
[ -n "$expected_all" ] || fail "found no shipped container images"
while IFS= read -r img; do
  [[ "$img" =~ @sha256:[0-9a-f]{64}$ ]] || fail "shipped image is not pinned by immutable @sha256 digest: $img"
done <<< "$expected_all"
build_go_img="$(grep -m1 '^GO_IMAGE=' "$REPO/deploy/build-bins.sh" | cut -d'"' -f2)"
[[ "$build_go_img" =~ @sha256:[0-9a-f]{64}$ ]] || fail "deploy/build-bins.sh GO_IMAGE is not pinned by immutable @sha256 digest: $build_go_img"

echo "pinned shipped images:"
printf '  %s\n' $expected_all
echo "shipped container images check: ok"

# Verify non-root headscale/lib ownership migration in core/hogman uses an
# absolute host path mounted on /hslib (never /lib) and fails loudly on error.
tmp_mig="$(mktemp -d)"
trap 'rm -rf "$tmp_mig"' EXIT
mkdir -p "$tmp_mig/bin" "$tmp_mig/data/headscale/lib" "$tmp_mig/data/headscale/config" "$tmp_mig/data/join-dl"
cat > "$tmp_mig/bin/id" <<'SH'
#!/bin/sh
echo 1000
SH
cat > "$tmp_mig/bin/find" <<'SH'
#!/bin/sh
echo "$1/db.sqlite"
SH
cat > "$tmp_mig/bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "$@" > "$FAKE_DOCKER_LOG"
exit "${FAKE_DOCKER_RC:-0}"
SH
chmod +x "$tmp_mig/bin/id" "$tmp_mig/bin/find" "$tmp_mig/bin/docker"
mig_fn="$(awk '/^own_runtime_files\(\)/,/^}/' "$REPO/core/hogman")"
(
  cd "$REPO/core"
  export PATH="$tmp_mig/bin:$PATH"
  export DATA="$tmp_mig/data" HOGMAN_UID=1000 HOGMAN_GID=1000
  export FAKE_DOCKER_LOG="$tmp_mig/docker.args"
  die() { echo "hogman: $*" >&2; exit 1; }
  eval "$mig_fn"
  own_runtime_files
) || fail "non-root own_runtime_files migration failed unexpectedly"
grep -qx -- "$tmp_mig/data/headscale/lib:/hslib" "$tmp_mig/docker.args" \
  || fail "own_runtime_files did not mount $tmp_mig/data/headscale/lib:/hslib (got: $(tr '\n' ' ' < "$tmp_mig/docker.args"))"
grep -qx -- "/hslib" "$tmp_mig/docker.args" \
  || fail "own_runtime_files did not chown /hslib"
! grep -q -- ":/lib$" "$tmp_mig/docker.args" \
  || fail "own_runtime_files mounted onto /lib"
mig_err="$(
  cd "$REPO/core"
  export PATH="$tmp_mig/bin:$PATH"
  export DATA="$tmp_mig/data" HOGMAN_UID=1000 HOGMAN_GID=1000
  export FAKE_DOCKER_LOG="$tmp_mig/docker.args" FAKE_DOCKER_RC=1
  die() { echo "hogman: $*" >&2; exit 1; }
  eval "$mig_fn"
  own_runtime_files 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$mig_err" && fail "own_runtime_files swallowed docker chown failure"
grep -q "sudo chown -R 1000:1000 $tmp_mig/data/headscale/lib" <<<"$mig_err" \
  || fail "own_runtime_files failure missing manual chown hint: $mig_err"
echo "non-root headscale/lib migration check: ok"

# Verify shared-binary hosted mode (REGISTRAR_IMAGE + FRONT_DOOR=true):
# 1) compose.yaml resolves REGISTRAR_IMAGE when pinned to sha256:<64-hex>, and
#    falls back to hogman/registrar:dev when unset.
pinned_id="sha256:1111111111111111111111111111111111111111111111111111111111111111"
old_id="sha256:2222222222222222222222222222222222222222222222222222222222222222"
pinned_cfg="$(REGISTRAR_IMAGE="$pinned_id" docker compose -p check -f compose.yaml -f compose.front.yaml config --format json)"
[ "$(jq -r '.services.registrar.image' <<<"$pinned_cfg")" = "$pinned_id" ] \
  || fail "compose front config did not resolve pinned REGISTRAR_IMAGE"
[ "$(jq -r '.services.registrar.image' <<<"$cfg")" = "hogman/registrar:dev" ] \
  || fail "compose default registrar image changed unexpectedly"

# 2) core/hogman load_env + use_prebuilt_or_build behavior for hosted vs standalone.
tmp_shared="$(mktemp -d)"
trap 'rm -rf "$tmp_mig" "$tmp_shared"' EXIT
mkdir -p "$tmp_shared/bin" "$tmp_shared/pen/data" "$tmp_shared/pen/registrar"
cat > "$tmp_shared/pen/.env" <<'ENV'
NETWORK=bobo
ZONE=bobo.pens.hogman.network
PUBLIC_HOST=bobo.gate.hogman.network
FRONT_DOOR=true
ENV
printf 'REGISTRAR_IMAGE=%s\n' "$old_id" > "$tmp_shared/pen/data/state.env"
cat > "$tmp_shared/bin/docker" <<'SH'
#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  [ "$3" = "${FAKE_PRESENT_IMAGE:-}" ] && exit 0
  exit 1
fi
echo "unexpected docker call: $*" >&2
exit 99
SH
chmod +x "$tmp_shared/bin/docker"

hogman_fns="$(awk '
  /^valid_host\(\)/,/^}/ { print }
  /^valid_ipv4\(\)/,/^}/ { print }
  /^valid_image_id\(\)/,/^}/ { print }
  /^load_env\(\)/,/^}/ { print }
  /^use_prebuilt_or_build\(\)/,/^}/ { print }
' "$REPO/core/hogman")"

# Caller REGISTRAR_IMAGE overrides stale state.env, skips data/join-dl, and uses --no-build.
shared_out="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="$pinned_id" FAKE_PRESENT_IMAGE="$pinned_id"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build
  printf '%s|%s\n' "$REGISTRAR_IMAGE" "$REGISTRAR_BUILD_FLAG"
)" || fail "hosted shared-binary load_env/use_prebuilt_or_build failed"
[ "$shared_out" = "$pinned_id|--no-build" ] \
  || fail "hosted shared-binary got '$shared_out', want '$pinned_id|--no-build'"
[ ! -e "$tmp_shared/pen/data/join-dl" ] \
  || fail "hosted pen unexpectedly created data/join-dl"
[ ! -e "$tmp_shared/pen/registrar/registrar.bin" ] \
  || fail "hosted pen unexpectedly created registrar/registrar.bin"

# Floating tags are rejected fail-closed.
bad_tag_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="hogman/registrar:latest"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$bad_tag_err" && fail "load_env accepted floating tag in REGISTRAR_IMAGE"
grep -q "immutable sha256" <<<"$bad_tag_err" || fail "load_env error missing immutable sha256 message: $bad_tag_err"

# Missing local REGISTRAR_IMAGE fails closed.
missing_img_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  export REGISTRAR_IMAGE="$pinned_id" FAKE_PRESENT_IMAGE="$old_id"
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$missing_img_err" && fail "use_prebuilt_or_build accepted absent local REGISTRAR_IMAGE"
grep -q "not present locally" <<<"$missing_img_err" || fail "missing image error unclear: $missing_img_err"

# Hosted pen without REGISTRAR_IMAGE and without prebuilt/registrar fails fast instead of building from source.
rm -f "$tmp_shared/pen/data/state.env"
no_reg_err="$(
  cd "$tmp_shared/pen"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/pen/data" STATE="$tmp_shared/pen/data/state.env"
  unset REGISTRAR_IMAGE
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build 2>&1
  echo UNEXPECTED_OK
)" || true
grep -q "UNEXPECTED_OK" <<<"$no_reg_err" && fail "hosted pen without REGISTRAR_IMAGE or prebuilt did not fail fast"
grep -q "no REGISTRAR_IMAGE" <<<"$no_reg_err" || fail "missing REGISTRAR_IMAGE error unclear: $no_reg_err"

# Standalone pen (FRONT_DOOR=false) preserves existing copy + --build behavior.
mkdir -p "$tmp_shared/standalone/data" "$tmp_shared/standalone/prebuilt/join" "$tmp_shared/standalone/registrar"
cat > "$tmp_shared/standalone/.env" <<'ENV'
NETWORK=solo
ZONE=solo.pens.hogman.network
PUBLIC_HOST=solo.gate.hogman.network
FRONT_DOOR=false
ENV
printf 'abc  hogman-Linux-x86_64\n' > "$tmp_shared/standalone/prebuilt/join/SHA256SUMS"
printf 'bin\n' > "$tmp_shared/standalone/prebuilt/join/hogman-Linux-x86_64"
solo_out="$(
  cd "$tmp_shared/standalone"
  export PATH="$tmp_shared/bin:$PATH" DATA="$tmp_shared/standalone/data" STATE="$tmp_shared/standalone/data/state.env"
  unset REGISTRAR_IMAGE
  die() { echo "hogman: $*" >&2; exit 1; }
  info() { :; }
  eval "$hogman_fns"
  load_env
  use_prebuilt_or_build
  printf '%s|%s\n' "${REGISTRAR_IMAGE:-}" "$REGISTRAR_BUILD_FLAG"
)" || fail "standalone use_prebuilt_or_build failed"
[ "$solo_out" = "|--build" ] || fail "standalone got '$solo_out', want '|--build'"
[ -f "$tmp_shared/standalone/data/join-dl/SHA256SUMS" ] || fail "standalone did not copy prebuilt/join to data/join-dl"
echo "hosted shared-binary mode check: ok"

# Verify optional external DERP map (DERP_MAP_FILE) and embedded DERP toggle (DERP_EMBEDDED):
# 1) compose.no-embedded-derp.yaml drops all host UDP STUN ports on headscale.
no_derp_cfg="$(docker compose -p check -f compose.yaml -f compose.front.yaml -f compose.no-embedded-derp.yaml config --format json)"
jq -e '((.services.headscale.ports // []) | length) == 0' <<<"$no_derp_cfg" >/dev/null \
  || fail "compose.no-embedded-derp.yaml did not drop headscale ports"

# 2) load_env + render_headscale across embedded, dual, external-only, rollback, and fail-closed errors.
tmp_derp="$(mktemp -d)"
trap 'rm -rf "$tmp_mig" "$tmp_shared" "$tmp_derp"' EXIT
mkdir -p "$tmp_derp/pen/data/headscale/config" "$tmp_derp/pen/templates"
cp "$REPO/core/templates/headscale.yaml" "$tmp_derp/pen/templates/headscale.yaml"
cat > "$tmp_derp/derp-map.yaml" <<'YAML'
regions:
  900:
    regionid: 900
    regioncode: relay1
    regionname: "Relay 1"
    nodes:
      - name: "900a"
        regionid: 900
        hostname: "derp1.example.com"
        ipv4: "198.51.100.10"
        stunport: 3478
        derpport: 443
YAML
ln -s "$tmp_derp/derp-map.yaml" "$tmp_derp/derp-map-link.yaml"
: > "$tmp_derp/derp-map-empty.yaml"

derp_fns="$(awk '
  /^valid_host\(\)/,/^}/ { print }
  /^valid_ipv4\(\)/,/^}/ { print }
  /^valid_image_id\(\)/,/^}/ { print }
  /^load_env\(\)/,/^}/ { print }
  /^render\(\)/,/^}/ { print }
  /^render_headscale\(\)/,/^}/ { print }
' "$REPO/core/hogman")"

run_derp_render() {
  (
    cd "$tmp_derp/pen"
    export DATA="$tmp_derp/pen/data" STATE="$tmp_derp/pen/data/state.env"
    die() { echo "hogman: $*" >&2; exit 1; }
    info() { :; }
    eval "$derp_fns"
    load_env
    render_headscale
    printf '%s\n' "$HEADSCALE_CONFIG_CHANGED"
  )
}

# Embedded default
cat > "$tmp_derp/pen/.env" <<'ENV'
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
PUBLIC_IPV4=198.51.100.20
STUN_PORT=3479
ENV
ch="$(run_derp_render)" || fail "embedded render_headscale failed"
[ "$ch" = "true" ] || fail "initial embedded render should mark HEADSCALE_CONFIG_CHANGED=true"
grep -q '^    enabled: true$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "embedded missing enabled: true"
grep -q '^    stun_listen_addr: 0.0.0.0:3479$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "embedded missing stun_listen_addr"
grep -q '^    ipv4: 198.51.100.20$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "embedded missing ipv4"
grep -q '^  paths: \[\]$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "embedded should have paths: []"
[ ! -e "$tmp_derp/pen/data/headscale/config/derp-map.yaml" ] || fail "embedded should not copy derp-map.yaml"
# Re-render with no changes -> HEADSCALE_CONFIG_CHANGED=false
ch="$(run_derp_render)" || fail "repeat embedded render failed"
[ "$ch" = "false" ] || fail "unchanged embedded render should set HEADSCALE_CONFIG_CHANGED=false"

# Dual mode (embedded + external DERP map)
cat >> "$tmp_derp/pen/.env" <<ENV
DERP_MAP_FILE=$tmp_derp/derp-map.yaml
DERP_EMBEDDED=true
ENV
ch="$(run_derp_render)" || fail "dual render_headscale failed"
[ "$ch" = "true" ] || fail "dual transition should set HEADSCALE_CONFIG_CHANGED=true"
grep -q '^    enabled: true$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "dual missing enabled: true"
grep -q '^    - /etc/headscale/derp-map.yaml$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "dual missing derp-map path"
cmp -s "$tmp_derp/derp-map.yaml" "$tmp_derp/pen/data/headscale/config/derp-map.yaml" || fail "dual derp-map.yaml content mismatch"

# External-only mode (embedded disabled, no STUN port)
cat > "$tmp_derp/pen/.env" <<ENV
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
PUBLIC_IPV4=198.51.100.20
DERP_MAP_FILE=$tmp_derp/derp-map.yaml
DERP_EMBEDDED=false
ENV
ch="$(run_derp_render)" || fail "external-only render_headscale failed"
[ "$ch" = "true" ] || fail "external-only transition should set HEADSCALE_CONFIG_CHANGED=true"
grep -q '^    enabled: false$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "external-only missing enabled: false"
grep -q '^    automatically_add_embedded_derp_region: false$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "external-only missing automatically_add_embedded_derp_region: false"
! grep -q 'stun_listen_addr:' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "external-only should omit stun_listen_addr"
! grep -q 'ipv4:' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "external-only should omit embedded ipv4"
grep -q '^    - /etc/headscale/derp-map.yaml$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "external-only missing derp-map path"

# Rollback to embedded removes copied derp-map.yaml even if caller env exports DERP_MAP_FILE
cat > "$tmp_derp/pen/.env" <<'ENV'
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
STUN_PORT=3479
DERP_EMBEDDED=true
ENV
ch="$(DERP_MAP_FILE="$tmp_derp/derp-map.yaml" DERP_EMBEDDED=false run_derp_render)" || fail "rollback render_headscale failed"
[ "$ch" = "true" ] || fail "rollback should set HEADSCALE_CONFIG_CHANGED=true"
[ ! -e "$tmp_derp/pen/data/headscale/config/derp-map.yaml" ] || fail "rollback did not remove derp-map.yaml"
grep -q '^  paths: \[\]$' "$tmp_derp/pen/data/headscale/config/config.yaml" || fail "rollback leaked caller DERP_MAP_FILE into config.yaml"

# Fail-closed: DERP_EMBEDDED=false without DERP_MAP_FILE
cat > "$tmp_derp/pen/.env" <<'ENV'
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
DERP_EMBEDDED=false
ENV
err_nomap="$(run_derp_render 2>&1 || true)"
grep -q "requires DERP_MAP_FILE" <<<"$err_nomap" || fail "DERP_EMBEDDED=false without DERP_MAP_FILE did not fail closed: $err_nomap"

# Fail-closed: symlink DERP_MAP_FILE rejected
cat > "$tmp_derp/pen/.env" <<ENV
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
DERP_EMBEDDED=false
DERP_MAP_FILE=$tmp_derp/derp-map-link.yaml
ENV
err_symlink="$(run_derp_render 2>&1 || true)"
grep -q "regular non-symlink file" <<<"$err_symlink" || fail "symlink DERP_MAP_FILE was not rejected: $err_symlink"

# Fail-closed: empty DERP_MAP_FILE rejected
cat > "$tmp_derp/pen/.env" <<ENV
NETWORK=bobo
ZONE=bobo.pens.example.com
PUBLIC_HOST=bobo.gate.example.com
DERP_EMBEDDED=false
DERP_MAP_FILE=$tmp_derp/derp-map-empty.yaml
ENV
err_empty="$(run_derp_render 2>&1 || true)"
grep -q "non-empty regular non-symlink file" <<<"$err_empty" || fail "empty DERP_MAP_FILE was not rejected: $err_empty"
echo "external DERP map & embedded toggle check: ok"
