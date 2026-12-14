# Phase 1: Challenge DNS + Pebble setup, pen deploy, and internet invite redemption.

step "Challenge DNS and test public CA (Pebble)"
if [ "$(uname -s)" != Linux ]; then
  echo "  SKIP  Linux required (Unix socket bind mounts for challenge-dns); CI runs this suite"
  exit 0
fi

mkdir -p "$ACME/cdns" "$ACME/sock" "$ACME/certs"
if [ "$(id -u)" = 0 ]; then chgrp 65532 "$ACME/sock"; fi
chmod 0750 "$ACME/sock"

HOST_GOARCH="$(test_goarch)"
if [ -n "$HOST_GOARCH" ] && [ -f "$SRC/prebuilt/test-bins/testdns-linux-$HOST_GOARCH" ]; then
  install -m 0755 "$SRC/prebuilt/test-bins/testdns-linux-$HOST_GOARCH" "$ACME/cdns/challenge-dns"
else
  docker run --rm -v "$REPO/core/test/testdns:/src:ro" -v "$ACME/cdns:/out" -w /src \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
    golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d \
    go build -o /out/challenge-dns . || exit 1
fi
docker network inspect hogman-test-acme >/dev/null 2>&1 || docker network create hogman-test-acme >/dev/null
docker rm -f hogman-run-cdns hogman-run-pebble >/dev/null 2>&1 || true
docker run -d --name hogman-run-cdns --network hogman-test-acme \
  -v "$ACME/cdns:/cdns" -v "$ACME/sock:/run/hogman-acme" \
  -e CDNS_LISTEN=0.0.0.0:53 -e CDNS_PENS_ZONE=pens.hogman.test -e CDNS_GATE_NAME=_acme-challenge.gate.hogman.test \
  -e CDNS_STATE=/cdns/state.json -e CDNS_API_SOCK=/run/hogman-acme/api.sock -e CDNS_ADMIN_SOCK=/cdns/admin.sock \
  -e CDNS_HOURLY_CAP=10 \
  alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf /cdns/challenge-dns serve >/dev/null
retry 20 env CDNS_ADMIN_SOCK="$ACME/cdns/admin.sock" "$ACME/cdns/challenge-dns" cred list || exit 1

gen_pebble_certs "$ACME/certs" "hogman-test-ca" "pebble" "DNS:pebble" 2
cat > "$ACME/pebble.json" <<'JSON'
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "/certs/server.crt", "privateKey": "/certs/server.key", "httpPort": 5002, "tlsPort": 5001,
  "externalAccountBindingRequired": false, "retryAfter": {"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa"}}
JSON
docker run -d --name hogman-run-pebble --network hogman-test-acme --network-alias pebble -e PEBBLE_VA_NOSLEEP=1 \
  -v "$ACME/certs:/certs:ro" -v "$ACME/pebble.json:/pebble.json:ro" \
  ghcr.io/letsencrypt/pebble:2.10.3@sha256:0c81f05db371f436c97fb894bd6d2ab8fc9c8e2ce40f8bef8a8e15941bcd75ef -config /pebble.json -dnsserver hogman-run-cdns:53 >/dev/null
# Connect Pebble and challenge-dns to the pen's single core network so registrar
# stays single-homed (matching production) while still reaching the test CA/DNS.
docker network inspect "${COMPOSE_PROJECT_NAME}_core" >/dev/null 2>&1 || docker network create "${COMPOSE_PROJECT_NAME}_core" >/dev/null
docker network connect "${COMPOSE_PROJECT_NAME}_core" hogman-run-cdns >/dev/null 2>&1 || true
docker network connect --alias pebble "${COMPOSE_PROJECT_NAME}_core" hogman-run-pebble >/dev/null 2>&1 || true
retry 30 docker run --rm --network hogman-test-acme -v "$ACME/certs:/c:ro" nicolaka/netshoot:v0.14@sha256:7f08c4aff13ff61a35d30e30c5c1ea8396eac6ab4ce19fd02d5a4b3b5d0d09a2 \
  curl -sf --cacert /c/ca.crt https://pebble:14000/dir || exit 1
docker run --rm --network hogman-test-acme -v "$ACME/certs:/c:ro" nicolaka/netshoot:v0.14@sha256:7f08c4aff13ff61a35d30e30c5c1ea8396eac6ab4ce19fd02d5a4b3b5d0d09a2 \
  curl -sf --cacert /c/ca.crt https://pebble:15000/roots/0 > "$ACME/issued-root.crt" || exit 1
cat "$ACME/certs/ca.crt" "$ACME/issued-root.crt" > "$ACME/bundle.crt"
chmod 644 "$ACME/issued-root.crt" "$ACME/bundle.crt"

rsync -a --exclude data --exclude .env "$SRC/" "$WORK/"
# Pin the ephemeral E2E Ed25519 public key into the throwaway $WORK copy of
# start.sh and start.ps1 so the test front door's /start accepts E2E-signed
# SHA256SUMS.sig without any runtime override or mutation of tracked scripts.
if [ -f "$WORK/prebuilt/test-bins/e2e-ed25519.pub.pem" ]; then
  python3 - "$WORK/join-page/start.sh" "$WORK/join-page/start.ps1" "$WORK/prebuilt/test-bins/e2e-ed25519.pub.pem" <<'PYEOF' || exit 1
import re, sys
pub = open(sys.argv[3], "r", encoding="utf-8").read().strip()

src_sh = open(sys.argv[1], "r", encoding="utf-8").read()
updated_sh, count_sh = re.subn(
    r"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='[^']+'",
    f"HOGMAN_RELEASE_ED25519_PUBKEYS_PEM='{pub}'",
    src_sh,
    count=1,
)
assert count_sh == 1, "start.sh missing HOGMAN_RELEASE_ED25519_PUBKEYS_PEM"
open(sys.argv[1], "w", encoding="utf-8").write(updated_sh)

src_ps1 = open(sys.argv[2], "r", encoding="utf-8").read()
updated_ps1, count_ps1 = re.subn(
    r"\$HogmanReleaseEd25519PubKeysPEM = @'\r?\n.*?\r?\n'@",
    f"$HogmanReleaseEd25519PubKeysPEM = @'\n{pub}\n'@",
    src_ps1,
    count=1,
    flags=re.S,
)
assert count_ps1 == 1, "start.ps1 missing $HogmanReleaseEd25519PubKeysPEM"
open(sys.argv[2], "w", encoding="utf-8").write(updated_ps1)
PYEOF
fi
cd "$WORK"
cat > .env <<EOF
NETWORK=bobo
ZONE=$ZONE
PUBLIC_HOST=$PUBLIC_HOST
PUBLIC_IPV4=
TEST_MODE=true
HOGMAN_ACME_SOCK_DIR=$ACME/sock
ACME_CA_URL=https://pebble:14000/dir
ACME_RESOLVERS=hogman-run-cdns:53
HOGMAN_TEST_ACME_ROOT=$ACME/certs/ca.crt
EOF
export HOGMAN_TEST_ACME_ROOT="$ACME/certs/ca.crt"


step "Deploy"
$H init || exit 1
cdns_out="$(CDNS_ADMIN_SOCK="$ACME/cdns/admin.sock" "$ACME/cdns/challenge-dns" cred add pen bobo)" || exit 1
cdns_tok="$(awk '/^token:/ {print $2}' <<<"$cdns_out")"
[ -n "$cdns_tok" ] || exit 1
install -d -m 0700 "$WORK/data/secrets/registrar"
( umask 077; printf '%s' "$cdns_tok" > "$WORK/data/secrets/registrar/challenge_dns_token" )
$H up   || exit 1
. ./data/state.env
check "the registrar is up and in sync" $H sync
check "the owner is created" $H member add root --role owner

step "Invites, redeemed from the internet"
token_of() { awk '/^token:/ {print $2}'; }
ALICE_TOKEN="$($H invite create --role admin --note "alice, colleague" | token_of)"
BOB_TOKEN="$($H invite create --note "bob" | token_of)"
check "owner minted two invites" test -n "$ALICE_TOKEN" -a -n "$BOB_TOKEN"

r="$(redeem "$ALICE_TOKEN" alice)"; alice_json="${r% *}"
check "alice redeems her invite (HTTP ${r##* })" test "${r##* }" = 201
ALICE_LAPTOP_KEY="$(jq -r .auth_key <<<"$alice_json")"
check "the enrolment carries the public zone without root fingerprint" \
  jq -e --arg z "$ZONE" '.zone == $z and (.root_fingerprint // "") == "" and (.root_ca // "") == ""' <<<"$alice_json"
check "the enrolment carries the control server" test "$(jq -r .login_server <<<"$alice_json")" = "https://$PUBLIC_HOST"
r="$(redeem "$ALICE_TOKEN" mallory)"
check "an invite works only once (HTTP ${r##* })" test "${r##* }" = 403
r="$(redeem "hmi_notarealtoken" mallory)"
check "a made-up invite is refused (HTTP ${r##* })" test "${r##* }" = 403
r="$(redeem "$BOB_TOKEN" alice)"
check "a taken handle is refused (HTTP ${r##* })" test "${r##* }" = 409
r="$(redeem "$BOB_TOKEN" bob)"; BOB_LAPTOP_KEY="$(jq -r .auth_key <<<"${r% *}")"
check "bob redeems his invite (HTTP ${r##* })" test "${r##* }" = 201
check "both invites now show as redeemed" test "$($H invite list | grep -c redeemed)" = 2

