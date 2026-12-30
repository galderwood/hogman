#!/usr/bin/env bash
# Reproducible real-binary Linux `ip netns` + `tc netem` + `conntrack` benchmark
# orchestrator comparing:
#   1. direct         (unencrypted baseline wire floor)
#   2. kernel-wg      (Linux kernel WireGuard)
#   3. wireguard-go   (userspace WireGuard TUN)
#   4. hogman         (unmodified shipped `hogman` binary across ALPN_STREAM UDP/TCP,
#                      ALPN_STREAM, and ALPN_WEB via BlindConnectProxy)
#
# Topology (strictly RFC 1918 10.200.0.0/16 — zero RFC 6598 CGNAT addresses):
#   bench-host   (10.200.1.2/24)
#     <-> bench-wan  (10.200.1.1/24, 10.200.2.1/24; symmetric tc netem)
#     <-> bench-nat  (10.200.2.2/24, 10.200.3.1/24; iptables MASQUERADE)
#     <-> bench-client (10.200.3.2/24)
#
# Safety guarantees:
#   - No-uplink 4-namespace RFC 1918 topology is the primary isolation boundary.
#   - Fails closed BEFORE touching namespaces if any registry/relay/apex targets
#     production (`hogman.network`, `hogpen.network`, `hogman-1`, `derp1`) or
#     uses a public / RFC 6598 CGNAT IP literal.
#   - Fails closed if any `bench-*` namespace already exists unless `--force-clean`
#     is explicitly passed; `trap cleanup EXIT` only deletes namespaces created
#     by the current run.
#   - Generates all WireGuard keys, CA/leaf certs, and throwaway HOGMAN_STATE_DIRs
#     strictly at runtime in a private temp dir wiped by `trap cleanup EXIT`.
#
# Bash 3.2+ and Bash 5 compatible (so `--dry-run` works on macOS as well as Linux).
set -euo pipefail

BENCH_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "$BENCH_DIR/.." && pwd)"
WORKLOAD_PY="$BENCH_DIR/workload.py"
REPORT_PY="$BENCH_DIR/report.py"

DEFAULT_PROFILES="clean_20ms_quiet,clean_20ms_saturated,clean_50ms_quiet,clean_50ms_saturated,lossy_3pct_50ms_quiet,lossy_3pct_50ms_saturated,nat_rebind_conntrack"
DEFAULT_SYSTEMS="direct,kernel-wg,wireguard-go,hogman"

HOGMAN_BIN=""
REGISTRY_URL=""
RELAY_URL=""
PEN_APEX="p.bench.internal"
CA_CERT=""
CLAIM_CODE_FILE=""
ADMISSION_VOUCHER_FILE=""
REGISTRY_IP="10.200.1.1"
RELAY_IP=""
ALLOW_INSECURE_HTTP=0
PROFILES="$DEFAULT_PROFILES"
SYSTEMS="$DEFAULT_SYSTEMS"
DURATION=15
BULK_MIB=50
MTU=1500
UDP_BYTES=""
OUT_DIR=""
DRY_RUN=0
FORCE_CLEAN=0

# Runtime state cleaned up unconditionally by trap cleanup EXIT.
TMP_DIR=""
CREATED_NETNS=()
CREATED_NETNS_HOSTS=()
CHILD_PIDS=()

# Network namespace names (isolated prefix).
NS_HOST="bench-host"
NS_WAN="bench-wan"
NS_NAT="bench-nat"
NS_CLIENT="bench-client"

# Ephemeral WireGuard / Hogman tracking state.
WG_GO_HOST_PID=""
WG_GO_CLIENT_PID=""
HOGMAN_HOST_DAEMON_PID=""
HOGMAN_CLIENT_DAEMON_PID=""
HOGMAN_GAME_PID=""
HOGMAN_STREAM_TCP_PID=""
HOGMAN_STREAM_BULK_PID=""
HOGMAN_GAME_TCP_PORT=""
HOGMAN_GAME_UDP_PORT=""
HOGMAN_STREAM_TCP_PORT=""
HOGMAN_STREAM_BULK_PORT=""
HOGMAN_PROXY_URL=""
HOGMAN_WEB_FQDN=""
HOGMAN_BENCH_CA=""
HOGMAN_PEN_SLUG=""

# Server ports inside bench-host.
SRV_TCP_PORT=19001
SRV_UDP_PORT=19001
SRV_BULK_PORT=19002
SRV_HTTP_PORT=19003

usage() {
  cat <<'EOF'
Usage: bench/run-bench.sh [OPTIONS]

Run the reproducible Linux `ip netns` + `tc netem` + `conntrack` benchmark suite
across `direct`, `kernel-wg`, `wireguard-go`, and the unmodified `hogman` binary.

Options:
  --hogman-bin <path>              Path to shipped `hogman` binary (auto-detected if omitted)
  --registry-url <url>             Non-production registry URL (required when `hogman` is enabled)
  --relay-url <url>                Non-production V3 iroh-relay URL (required when `hogman` is enabled)
  --apex <domain>                  Non-production pen apex domain (default: p.bench.internal)
  --ca-cert <path>                 Optional PEM CA bundle for isolated bench registry/relay
  --claim-code-file <path>         Optional 0600 signup claim-code file for non-prod dev registry
  --admission-voucher-file <path>  Optional 0600 admission voucher JSON for non-prod dev registry
  --registry-ip <ip>               IP mapped for registry hostname in /etc/netns/bench-*/hosts
                                   (default: 10.200.1.1; set empty "" to use normal DNS)
  --relay-ip <ip>                  IP mapped for relay hostname in /etc/netns/bench-*/hosts
                                   (defaults to --registry-ip)
  --allow-insecure-http            Pass --allow-insecure-http to hogman (local non-TLS harness only)
  --profiles <csv>                 Comma-separated profiles (default: all 7 profiles)
  --systems <csv>                  Comma-separated systems: direct,kernel-wg,wireguard-go,hogman
  --duration <secs>                Measurement window per workload in seconds (default: 15)
  --bulk-mib <mib>                 Bulk download & saturation size in MiB (default: 50)
  --mtu <bytes>                    WAN transit MTU: 1500 or 1280 (default: 1500)
  --udp-bytes <bytes>              UDP datagram payload bytes (default: 1300 for MTU 1500, 1200 for MTU 1280)
  --out-dir <dir>                  Output directory for results.jsonl, summary.md, summary.json
  --force-clean                    Remove pre-existing bench-* namespaces before setup (default: fail closed)
  --dry-run                        Verify safety guards, parse options, print plan without root/netns
  -h, --help                       Show this help message
EOF
}

log() {
  printf '[bench %s] %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2
}

die() {
  printf '[bench ERROR] %s\n' "$*" >&2
  exit 1
}

track_pid() {
  local pid="$1"
  if [ -n "$pid" ]; then
    CHILD_PIDS+=("$pid")
  fi
}

cleanup() {
  local rc=$?
  set +e

  if [ "${#CHILD_PIDS[@]}" -gt 0 ]; then
    local pid
    for pid in "${CHILD_PIDS[@]}"; do
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
      fi
    done
    # Brief bounded drain before SIGKILL fallback.
    local waited=0
    while [ "$waited" -lt 20 ]; do
      local alive=0
      for pid in "${CHILD_PIDS[@]}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [ "$alive" -eq 0 ] && break
      sleep 0.1
      waited=$((waited + 1))
    done
    for pid in "${CHILD_PIDS[@]}"; do
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
      fi
    done
  fi

  if [ "${#CREATED_NETNS[@]}" -gt 0 ]; then
    local i
    for ((i = ${#CREATED_NETNS[@]} - 1; i >= 0; i--)); do
      ip netns del "${CREATED_NETNS[$i]}" 2>/dev/null || true
    done
  fi

  if [ "${#CREATED_NETNS_HOSTS[@]}" -gt 0 ]; then
    local ns
    for ns in "${CREATED_NETNS_HOSTS[@]}"; do
      rm -rf "/etc/netns/$ns" 2>/dev/null || true
    done
  fi

  if [ -n "$WG_GO_HOST_PID" ]; then
    rm -f /var/run/wireguard/wg1h.sock 2>/dev/null || true
  fi
  if [ -n "$WG_GO_CLIENT_PID" ]; then
    rm -f /var/run/wireguard/wg1c.sock 2>/dev/null || true
  fi

  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR" 2>/dev/null || true
  fi

  exit "$rc"
}

trap cleanup EXIT

ORIG_ARGS=("$@")

while [ "$#" -gt 0 ]; do
  case "$1" in
    --hogman-bin)
      [ "$#" -ge 2 ] || die "--hogman-bin requires a value"
      HOGMAN_BIN="$2"
      shift 2
      ;;
    --registry-url)
      [ "$#" -ge 2 ] || die "--registry-url requires a value"
      REGISTRY_URL="$2"
      shift 2
      ;;
    --relay-url)
      [ "$#" -ge 2 ] || die "--relay-url requires a value"
      RELAY_URL="$2"
      shift 2
      ;;
    --apex)
      [ "$#" -ge 2 ] || die "--apex requires a value"
      PEN_APEX="$2"
      shift 2
      ;;
    --ca-cert)
      [ "$#" -ge 2 ] || die "--ca-cert requires a value"
      CA_CERT="$2"
      shift 2
      ;;
    --claim-code-file)
      [ "$#" -ge 2 ] || die "--claim-code-file requires a value"
      CLAIM_CODE_FILE="$2"
      shift 2
      ;;
    --admission-voucher-file)
      [ "$#" -ge 2 ] || die "--admission-voucher-file requires a value"
      ADMISSION_VOUCHER_FILE="$2"
      shift 2
      ;;
    --registry-ip)
      [ "$#" -ge 2 ] || die "--registry-ip requires a value"
      REGISTRY_IP="$2"
      shift 2
      ;;
    --relay-ip)
      [ "$#" -ge 2 ] || die "--relay-ip requires a value"
      RELAY_IP="$2"
      shift 2
      ;;
    --allow-insecure-http)
      ALLOW_INSECURE_HTTP=1
      shift
      ;;
    --profiles)
      [ "$#" -ge 2 ] || die "--profiles requires a value"
      PROFILES="$2"
      shift 2
      ;;
    --systems)
      [ "$#" -ge 2 ] || die "--systems requires a value"
      SYSTEMS="$2"
      shift 2
      ;;
    --duration)
      [ "$#" -ge 2 ] || die "--duration requires a value"
      DURATION="$2"
      shift 2
      ;;
    --bulk-mib)
      [ "$#" -ge 2 ] || die "--bulk-mib requires a value"
      BULK_MIB="$2"
      shift 2
      ;;
    --mtu)
      [ "$#" -ge 2 ] || die "--mtu requires a value"
      MTU="$2"
      shift 2
      ;;
    --udp-bytes)
      [ "$#" -ge 2 ] || die "--udp-bytes requires a value"
      UDP_BYTES="$2"
      shift 2
      ;;
    --out-dir)
      [ "$#" -ge 2 ] || die "--out-dir requires a value"
      OUT_DIR="$2"
      shift 2
      ;;
    --force-clean)
      FORCE_CLEAN=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (pass --help for usage)"
      ;;
  esac
done

[ -n "$RELAY_IP" ] || RELAY_IP="$REGISTRY_IP"
if [ -z "$UDP_BYTES" ]; then
  if [ "$MTU" -le 1280 ]; then
    UDP_BYTES=1200
  else
    UDP_BYTES=1300
  fi
fi
if [ -z "$OUT_DIR" ]; then
  OUT_DIR="$PWD/bench-results-$(date -u +%Y%m%dT%H%M%SZ)"
fi

# Helper: check if CSV list contains item.
csv_contains() {
  local csv="$1" needle="$2"
  case ",$csv," in
    *,"$needle",*) return 0 ;;
    *) return 1 ;;
  esac
}

# Validate profile names.
validate_profiles() {
  local IFS=','
  local p
  for p in $PROFILES; do
    case "$p" in
      clean_20ms_quiet|clean_20ms_saturated|clean_50ms_quiet|clean_50ms_saturated|lossy_3pct_50ms_quiet|lossy_3pct_50ms_saturated|nat_rebind_conntrack)
        ;;
      *)
        die "unknown profile '$p' (expected one of: $DEFAULT_PROFILES)"
        ;;
    esac
  done
}

# Validate system names.
validate_systems() {
  local IFS=','
  local s
  for s in $SYSTEMS; do
    case "$s" in
      direct|kernel-wg|wireguard-go|hogman)
        ;;
      *)
        die "unknown system '$s' (expected one of: $DEFAULT_SYSTEMS)"
        ;;
    esac
  done
}

validate_profiles
validate_systems

# CRITICAL FAIL-CLOSED SAFETY GUARD (runs BEFORE root check or touching any netns).
run_safety_check() {
  local safety_args=("safety-check" "--apex" "$PEN_APEX")
  if [ -n "$REGISTRY_URL" ]; then
    safety_args+=("--registry-url" "$REGISTRY_URL")
  fi
  if [ -n "$RELAY_URL" ]; then
    safety_args+=("--relay-url" "$RELAY_URL")
  fi
  python3 "$WORKLOAD_PY" "${safety_args[@]}" >/dev/null
}

run_safety_check

if csv_contains "$SYSTEMS" "hogman"; then
  if [ -z "$REGISTRY_URL" ] || [ -z "$RELAY_URL" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      REGISTRY_URL="${REGISTRY_URL:-https://registry.bench.internal:8443}"
      RELAY_URL="${RELAY_URL:-https://relay.bench.internal:8443}"
      run_safety_check
    else
      die "system 'hogman' requires both --registry-url and --relay-url (non-production only)"
    fi
  fi
  if [ -z "$HOGMAN_BIN" ]; then
    if [ -x "$REPO_DIR/target/release/hogman" ]; then
      HOGMAN_BIN="$REPO_DIR/target/release/hogman"
    elif command -v hogman >/dev/null 2>&1; then
      HOGMAN_BIN="$(command -v hogman)"
    elif [ "$DRY_RUN" -eq 1 ]; then
      HOGMAN_BIN="hogman"
    else
      die "could not locate 'hogman' binary; pass --hogman-bin <path>"
    fi
  fi
fi

# Profile parameter decoder: prints "rtt_ms loss_pct saturated mode"
profile_params() {
  case "$1" in
    clean_20ms_quiet)          echo "20 0 0 standard" ;;
    clean_20ms_saturated)      echo "20 0 1 standard" ;;
    clean_50ms_quiet)          echo "50 0 0 standard" ;;
    clean_50ms_saturated)      echo "50 0 1 standard" ;;
    lossy_3pct_50ms_quiet)     echo "50 3 0 standard" ;;
    lossy_3pct_50ms_saturated) echo "50 3 1 standard" ;;
    nat_rebind_conntrack)      echo "20 0 0 nat_rebind" ;;
    *) die "unknown profile '$1'" ;;
  esac
}

# Helper: return 0 if namespace exists in `ip netns list`, 1 if absent, 2 on error.
netns_exists() {
  local target="$1"
  local out existing line
  out="$(ip netns list 2>/dev/null)" || return 2
  existing="$(printf '%s\n' "$out" | awk 'NF {print $1}')"
  [ -n "$existing" ] || return 1
  while IFS= read -r line; do
    if [ "$line" = "$target" ]; then
      return 0
    fi
  done <<EOF_NETNS
$existing
EOF_NETNS
  return 1
}

# Fail closed if any bench-* namespace already exists unless --force-clean is set.
check_preexisting_netns() {
  if ! command -v ip >/dev/null 2>&1; then
    if [ "$DRY_RUN" -eq 1 ]; then
      return 0
    fi
    die "missing required tool: ip"
  fi

  local out existing ns line
  if ! out="$(ip netns list 2>/dev/null)"; then
    if [ "$DRY_RUN" -eq 1 ]; then
      return 0
    fi
    die "failed to list existing network namespaces via 'ip netns list'"
  fi
  existing="$(printf '%s\n' "$out" | awk 'NF {print $1}')"
  [ -n "$existing" ] || return 0

  for ns in "$NS_HOST" "$NS_WAN" "$NS_NAT" "$NS_CLIENT"; do
    while IFS= read -r line; do
      if [ "$line" = "$ns" ]; then
        if [ "$FORCE_CLEAN" -ne 1 ]; then
          die "refusing to destroy pre-existing netns '$ns'; pass --force-clean to remove stale bench namespaces"
        fi
      fi
    done <<EOF_NETNS
$existing
EOF_NETNS
  done
}

if [ "$DRY_RUN" -eq 1 ]; then
  if [ "$(uname -s)" = "Linux" ]; then
    check_preexisting_netns
  fi
  FORCE_CLEAN_LABEL="false"
  if [ "$FORCE_CLEAN" -eq 1 ]; then
    FORCE_CLEAN_LABEL="true"
  fi
  cat <<EOF
Hogman Netns Benchmark Suite — DRY RUN (safety-check: PASSED)

Topology (RFC 1918 10.200.0.0/16):
  $NS_HOST   (10.200.1.2/24)
    <-> $NS_WAN  (10.200.1.1/24, 10.200.2.1/24; symmetric tc netem delay=rtt/2 loss=loss/2)
    <-> $NS_NAT  (10.200.2.2/24, 10.200.3.1/24; iptables MASQUERADE + conntrack)
    <-> $NS_CLIENT (10.200.3.2/24)

Configuration:
  systems:      $SYSTEMS
  profiles:     $PROFILES
  duration_s:   $DURATION
  bulk_mib:     $BULK_MIB
  mtu:          $MTU
  udp_bytes:    $UDP_BYTES
  out_dir:      $OUT_DIR
  force_clean:  $FORCE_CLEAN_LABEL
  hogman_bin:   ${HOGMAN_BIN:-<unused>}
  registry_url: ${REGISTRY_URL:-<unused>}
  relay_url:    ${RELAY_URL:-<unused>}
  pen_apex:     $PEN_APEX

Profile Matrix:
EOF
  IFS=',' read -r -a DRY_PROFILES <<< "$PROFILES"
  for p in "${DRY_PROFILES[@]}"; do
    IFS=' ' read -r rtt loss sat mode <<EOF2
$(profile_params "$p")
EOF2
    printf '  - %-26s rtt=%sms  loss=%s%%  saturated=%s  mode=%s\n' "$p" "$rtt" "$loss" "$sat" "$mode"
  done
  exit 0
fi

# ---------------------------------------------------------------------------
# Live Linux Preflight Checks
# ---------------------------------------------------------------------------
[ "$(uname -s)" = "Linux" ] || die "live benchmark runs require Linux (ip netns + tc netem + iptables + conntrack); use --dry-run on non-Linux hosts"
[ "$(id -u)" -eq 0 ] || die "live benchmark runs require root (for ip netns, tc netem, iptables, conntrack, wireguard)"

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"
}

require_cmd python3
require_cmd ip
require_cmd tc
require_cmd iptables
require_cmd sysctl
require_cmd conntrack
if csv_contains "$SYSTEMS" "kernel-wg" || csv_contains "$SYSTEMS" "wireguard-go"; then
  require_cmd wg
fi
if csv_contains "$SYSTEMS" "wireguard-go"; then
  require_cmd wireguard-go
fi
if csv_contains "$SYSTEMS" "hogman"; then
  require_cmd openssl
  [ -x "$HOGMAN_BIN" ] || die "hogman binary is not executable: $HOGMAN_BIN"
fi

# Fail closed before creating temp dirs or touching namespaces if stale bench-* namespaces exist.
check_preexisting_netns

TMP_DIR="$(mktemp -d /tmp/hogman-bench-XXXXXX)"
chmod 0700 "$TMP_DIR"
mkdir -p "$OUT_DIR"
RESULTS_JSONL="$OUT_DIR/results.jsonl"
: > "$RESULTS_JSONL"

# ---------------------------------------------------------------------------
# Provenance Metadata Record
# ---------------------------------------------------------------------------
REPRODUCE_CMD="sudo bench/run-bench.sh"
if [ "${#ORIG_ARGS[@]}" -gt 0 ]; then
  for a in "${ORIG_ARGS[@]}"; do
    REPRODUCE_CMD="$REPRODUCE_CMD $(printf '%q' "$a")"
  done
fi

META_ARGS=(
  "metadata"
  "--repo-dir" "$REPO_DIR"
  "--reproduce-cmd" "$REPRODUCE_CMD"
  "--profiles" "$PROFILES"
  "--systems" "$SYSTEMS"
  "--duration" "$DURATION"
  "--bulk-mib" "$BULK_MIB"
  "--mtu" "$MTU"
  "--out" "$RESULTS_JSONL"
)
if [ -n "$HOGMAN_BIN" ] && [ -x "$HOGMAN_BIN" ]; then
  META_ARGS+=("--hogman-bin" "$HOGMAN_BIN")
fi
python3 "$WORKLOAD_PY" "${META_ARGS[@]}" >/dev/null

# ---------------------------------------------------------------------------
# Topology Setup (`bench-host` <-> `bench-wan` <-> `bench-nat` <-> `bench-client`)
# ---------------------------------------------------------------------------
setup_netns_hosts() {
  local reg_host="" rel_host=""
  if [ -n "$REGISTRY_URL" ]; then
    reg_host="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).hostname or "")' "$REGISTRY_URL")"
  fi
  if [ -n "$RELAY_URL" ]; then
    rel_host="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.urlparse(sys.argv[1]).hostname or "")' "$RELAY_URL")"
  fi

  local ns
  if [ "${#CREATED_NETNS[@]}" -gt 0 ]; then
    for ns in "${CREATED_NETNS[@]}"; do
      mkdir -p "/etc/netns/$ns"
      CREATED_NETNS_HOSTS+=("$ns")
      {
        echo "127.0.0.1 localhost"
        echo "::1 localhost"
        if [ -n "$reg_host" ] && [ -n "$REGISTRY_IP" ]; then
          echo "$REGISTRY_IP $reg_host"
        fi
        if [ -n "$rel_host" ] && [ -n "$RELAY_IP" ] && [ "$rel_host" != "$reg_host" ]; then
          echo "$RELAY_IP $rel_host"
        fi
      } > "/etc/netns/$ns/hosts"
    done
  fi
}

setup_topology() {
  check_preexisting_netns

  log "Creating 4-namespace RFC 1918 (10.200.0.0/16) topology"
  local ns rc
  for ns in "$NS_CLIENT" "$NS_NAT" "$NS_WAN" "$NS_HOST"; do
    rc=0
    netns_exists "$ns" || rc=$?
    if [ "$rc" -eq 2 ]; then
      die "failed to list existing network namespaces via 'ip netns list'"
    elif [ "$rc" -eq 0 ]; then
      if [ "$FORCE_CLEAN" -ne 1 ]; then
        die "refusing to destroy pre-existing netns '$ns'; pass --force-clean to remove stale bench namespaces"
      fi
      log "Removing pre-existing namespace '$ns' (--force-clean)"
      ip netns del "$ns"
      rm -rf "/etc/netns/$ns" 2>/dev/null || true
    fi
    ip netns add "$ns"
    CREATED_NETNS+=("$ns")
    ip netns exec "$ns" ip link set lo up
  done
  setup_netns_hosts

  # Link 1: bench-host <-> bench-wan
  ip link add veth-host type veth peer name veth-wan-h
  ip link set veth-host netns "$NS_HOST"
  ip link set veth-wan-h netns "$NS_WAN"

  # Link 2: bench-wan <-> bench-nat
  ip link add veth-wan-n type veth peer name veth-nat-w
  ip link set veth-wan-n netns "$NS_WAN"
  ip link set veth-nat-w netns "$NS_NAT"

  # Link 3: bench-nat <-> bench-client
  ip link add veth-nat-c type veth peer name veth-client
  ip link set veth-nat-c netns "$NS_NAT"
  ip link set veth-client netns "$NS_CLIENT"

  # Configure bench-host
  ip netns exec "$NS_HOST" ip addr add 10.200.1.2/24 dev veth-host
  ip netns exec "$NS_HOST" ip link set veth-host mtu "$MTU" up
  ip netns exec "$NS_HOST" ip route add default via 10.200.1.1

  # Configure bench-wan (pure transit router; no direct route to client LAN behind NAT)
  ip netns exec "$NS_WAN" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_WAN" ip addr add 10.200.1.1/24 dev veth-wan-h
  ip netns exec "$NS_WAN" ip addr add 10.200.2.1/24 dev veth-wan-n
  ip netns exec "$NS_WAN" ip link set veth-wan-h mtu "$MTU" up
  ip netns exec "$NS_WAN" ip link set veth-wan-n mtu "$MTU" up

  # Configure bench-nat (realistic stateful home NAT with MASQUERADE)
  ip netns exec "$NS_NAT" sysctl -qw net.ipv4.ip_forward=1
  ip netns exec "$NS_NAT" ip addr add 10.200.2.2/24 dev veth-nat-w
  ip netns exec "$NS_NAT" ip addr add 10.200.3.1/24 dev veth-nat-c
  ip netns exec "$NS_NAT" ip link set veth-nat-w mtu "$MTU" up
  ip netns exec "$NS_NAT" ip link set veth-nat-c mtu "$MTU" up
  ip netns exec "$NS_NAT" ip route add default via 10.200.2.1
  ip netns exec "$NS_NAT" iptables -P FORWARD DROP
  ip netns exec "$NS_NAT" iptables -A FORWARD -i veth-nat-c -o veth-nat-w -j ACCEPT
  ip netns exec "$NS_NAT" iptables -A FORWARD -i veth-nat-w -o veth-nat-c -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ip netns exec "$NS_NAT" iptables -t nat -A POSTROUTING -o veth-nat-w -j MASQUERADE

  # Configure bench-client
  ip netns exec "$NS_CLIENT" ip addr add 10.200.3.2/24 dev veth-client
  ip netns exec "$NS_CLIENT" ip link set veth-client mtu "$MTU" up
  ip netns exec "$NS_CLIENT" ip route add default via 10.200.3.1
}

apply_netem() {
  local rtt_ms="$1"
  local loss_pct="$2"
  local half_delay half_loss
  half_delay="$(python3 -c 'import sys; print(f"{float(sys.argv[1])/2.0:g}")' "$rtt_ms")"
  half_loss="$(python3 -c 'import sys; print(f"{float(sys.argv[1])/2.0:g}")' "$loss_pct")"

  local dev
  for dev in veth-wan-h veth-wan-n; do
    if [ "$loss_pct" = "0" ] || [ "$loss_pct" = "0.0" ]; then
      ip netns exec "$NS_WAN" tc qdisc replace dev "$dev" root netem delay "${half_delay}ms"
    else
      ip netns exec "$NS_WAN" tc qdisc replace dev "$dev" root netem delay "${half_delay}ms" loss "${half_loss}%"
    fi
  done
}

start_workload_server() {
  local ready_file="$TMP_DIR/server.ready"
  log "Starting workload responder inside $NS_HOST"
  ip netns exec "$NS_HOST" python3 "$WORKLOAD_PY" server \
    --bind 0.0.0.0 \
    --tcp-port "$SRV_TCP_PORT" \
    --udp-port "$SRV_UDP_PORT" \
    --bulk-port "$SRV_BULK_PORT" \
    --http-port "$SRV_HTTP_PORT" \
    --ready-file "$ready_file" \
    >"$TMP_DIR/server.log" 2>&1 &
  track_pid "$!"

  local waited=0
  while [ ! -s "$ready_file" ] && [ "$waited" -lt 100 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  [ -s "$ready_file" ] || die "workload server failed to become ready (see $TMP_DIR/server.log)"
  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" probe --host 10.200.1.2 --port "$SRV_TCP_PORT" --timeout 10
}

# ---------------------------------------------------------------------------
# System 2: Linux Kernel WireGuard (`kernel-wg`)
# ---------------------------------------------------------------------------
setup_kernel_wg() {
  log "Configuring ephemeral kernel WireGuard (wg0, 10.200.10.1 <-> 10.200.10.2)"
  local wg_dir="$TMP_DIR/wg-kernel"
  mkdir -p "$wg_dir"
  chmod 0700 "$wg_dir"
  umask 077
  wg genkey > "$wg_dir/host.key"
  wg pubkey < "$wg_dir/host.key" > "$wg_dir/host.pub"
  wg genkey > "$wg_dir/client.key"
  wg pubkey < "$wg_dir/client.key" > "$wg_dir/client.pub"

  local host_pub client_pub wg_mtu
  host_pub="$(cat "$wg_dir/host.pub")"
  client_pub="$(cat "$wg_dir/client.pub")"
  wg_mtu=$((MTU - 80))

  ip netns exec "$NS_HOST" ip link add wg0 type wireguard
  ip netns exec "$NS_HOST" ip addr add 10.200.10.1/24 dev wg0
  ip netns exec "$NS_HOST" wg set wg0 listen-port 51820 private-key "$wg_dir/host.key" \
    peer "$client_pub" allowed-ips 10.200.10.2/32
  ip netns exec "$NS_HOST" ip link set wg0 mtu "$wg_mtu" up

  ip netns exec "$NS_CLIENT" ip link add wg0 type wireguard
  ip netns exec "$NS_CLIENT" ip addr add 10.200.10.2/24 dev wg0
  ip netns exec "$NS_CLIENT" wg set wg0 private-key "$wg_dir/client.key" \
    peer "$host_pub" endpoint 10.200.1.2:51820 allowed-ips 10.200.10.1/32 persistent-keepalive 15
  ip netns exec "$NS_CLIENT" ip link set wg0 mtu "$wg_mtu" up

  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" probe --host 10.200.10.1 --port "$SRV_TCP_PORT" --timeout 15
}

# ---------------------------------------------------------------------------
# System 3: Userspace `wireguard-go`
# ---------------------------------------------------------------------------
setup_wireguard_go() {
  log "Configuring ephemeral userspace wireguard-go (wg1, 10.200.11.1 <-> 10.200.11.2)"
  local wg_dir="$TMP_DIR/wg-go"
  mkdir -p "$wg_dir"
  chmod 0700 "$wg_dir"
  umask 077
  wg genkey > "$wg_dir/host.key"
  wg pubkey < "$wg_dir/host.key" > "$wg_dir/host.pub"
  wg genkey > "$wg_dir/client.key"
  wg pubkey < "$wg_dir/client.key" > "$wg_dir/client.pub"

  local host_key client_key host_pub client_pub wg_mtu
  host_key="$(cat "$wg_dir/host.key")"
  client_key="$(cat "$wg_dir/client.key")"
  host_pub="$(cat "$wg_dir/host.pub")"
  client_pub="$(cat "$wg_dir/client.pub")"
  wg_mtu=$((MTU - 80))

  cat > "$wg_dir/host.conf" <<EOF
[Interface]
PrivateKey = $host_key
ListenPort = 51821

[Peer]
PublicKey = $client_pub
AllowedIPs = 10.200.11.2/32
EOF

  cat > "$wg_dir/client.conf" <<EOF
[Interface]
PrivateKey = $client_key

[Peer]
PublicKey = $host_pub
Endpoint = 10.200.1.2:51821
AllowedIPs = 10.200.11.1/32
PersistentKeepalive = 15
EOF

  # Run wireguard-go with isolated UAPI socket directories per netns using mount or
  # distinct interface names (wg1h vs wg1c) so host and client UAPI sockets under
  # /var/run/wireguard never collide on the shared host filesystem!
  ip netns exec "$NS_HOST" env WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 \
    wireguard-go -f wg1h >"$TMP_DIR/wggo-host.log" 2>&1 &
  WG_GO_HOST_PID="$!"
  track_pid "$WG_GO_HOST_PID"

  ip netns exec "$NS_CLIENT" env WG_I_PREFER_BUGGY_USERSPACE_TO_POLISHED_KMOD=1 \
    wireguard-go -f wg1c >"$TMP_DIR/wggo-client.log" 2>&1 &
  WG_GO_CLIENT_PID="$!"
  track_pid "$WG_GO_CLIENT_PID"

  local waited=0
  while [ "$waited" -lt 100 ]; do
    if ip netns exec "$NS_HOST" ip link show wg1h >/dev/null 2>&1 \
      && ip netns exec "$NS_CLIENT" ip link show wg1c >/dev/null 2>&1 \
      && [ -S /var/run/wireguard/wg1h.sock ] \
      && [ -S /var/run/wireguard/wg1c.sock ]; then
      break
    fi
    sleep 0.1
    waited=$((waited + 1))
  done

  ip netns exec "$NS_HOST" ip addr add 10.200.11.1/24 dev wg1h
  ip netns exec "$NS_HOST" wg setconf wg1h "$wg_dir/host.conf"
  ip netns exec "$NS_HOST" ip link set wg1h mtu "$wg_mtu" up

  ip netns exec "$NS_CLIENT" ip addr add 10.200.11.2/24 dev wg1c
  ip netns exec "$NS_CLIENT" wg setconf wg1c "$wg_dir/client.conf"
  ip netns exec "$NS_CLIENT" ip link set wg1c mtu "$wg_mtu" up

  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" probe --host 10.200.11.1 --port "$SRV_TCP_PORT" --timeout 15
}

# ---------------------------------------------------------------------------
# System 4: Shipped `hogman` binary (`hogman-game`, `hogman-stream`, `hogman-web`)
# ---------------------------------------------------------------------------
hogman_global_flags() {
  if [ "$ALLOW_INSECURE_HTTP" -eq 1 ]; then
    echo "--allow-insecure-http"
  fi
}

setup_hogman_pki() {
  local pki_dir="$TMP_DIR/pki"
  mkdir -p "$pki_dir"
  chmod 0700 "$pki_dir"
  umask 077

  # Runtime-only ephemeral bench CA (wiped on EXIT; includes SKI for Python 3.13+ strict X.509).
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$pki_dir/bench-ca.key" \
    -out "$pki_dir/bench-ca.crt" \
    -days 2 \
    -subj "/CN=Hogman Ephemeral Bench CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    >/dev/null 2>&1

  # Combined SSL_CERT_FILE trusting system roots + optional registry/relay CA + bench CA.
  : > "$pki_dir/ssl-bundle.pem"
  if [ -r /etc/ssl/certs/ca-certificates.crt ]; then
    cat /etc/ssl/certs/ca-certificates.crt >> "$pki_dir/ssl-bundle.pem"
  fi
  if [ -n "$CA_CERT" ] && [ -r "$CA_CERT" ]; then
    cat "$CA_CERT" >> "$pki_dir/ssl-bundle.pem"
  fi
  cat "$pki_dir/bench-ca.crt" >> "$pki_dir/ssl-bundle.pem"
  HOGMAN_BENCH_CA="$pki_dir/bench-ca.crt"
}

issue_ephemeral_share_bundle() {
  local fqdn="$1"
  local acme_dir="$2"
  local pki_dir="$TMP_DIR/pki"
  umask 077

  cat > "$pki_dir/leaf.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:$fqdn
EOF

  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$pki_dir/leaf.key" \
    -out "$pki_dir/leaf.csr" \
    -subj "/CN=$fqdn" \
    >/dev/null 2>&1

  openssl x509 -req \
    -in "$pki_dir/leaf.csr" \
    -CA "$pki_dir/bench-ca.crt" \
    -CAkey "$pki_dir/bench-ca.key" \
    -CAcreateserial \
    -out "$pki_dir/leaf.crt" \
    -days 2 \
    -extfile "$pki_dir/leaf.ext" \
    >/dev/null 2>&1

  local cert_dir="$acme_dir/certs/$fqdn"
  mkdir -p "$acme_dir" "$acme_dir/certs" "$acme_dir/locks" "$cert_dir"
  chmod 0700 "$acme_dir" "$acme_dir/certs" "$acme_dir/locks" "$cert_dir"

  # Write strict 0600 bundle.json matching hogman-acme's CertBundleFile schema.
  python3 - "$fqdn" "$pki_dir/leaf.crt" "$pki_dir/bench-ca.crt" "$pki_dir/leaf.key" "$cert_dir/bundle.json" <<'PY'
import json, os, sys, time
fqdn, leaf_crt, ca_crt, leaf_key, out_path = sys.argv[1:6]
now = int(time.time())
cert_pem = open(leaf_crt, "r", encoding="utf-8").read() + open(ca_crt, "r", encoding="utf-8").read()
key_pem = open(leaf_key, "r", encoding="utf-8").read()
bundle = {
    "cert_pem": cert_pem,
    "key_pem": key_pem,
    "meta": {
        "fqdn": fqdn,
        "provider": "lets_encrypt",
        "ca_directory_url": "https://acme.bench.internal/directory",
        "account_id": "bench-ephemeral",
        "not_before_unix": now - 300,
        "not_after_unix": now + 86400 * 2,
        "issued_at_unix": now,
    },
}
tmp = out_path + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    json.dump(bundle, fh)
os.replace(tmp, out_path)
os.chmod(out_path, 0o600)
PY
}

wait_hogman_daemon_ready() {
  local ns="$1"
  local state_dir="$2"
  local waited=0
  local extra_flags
  extra_flags="$(hogman_global_flags)"
  while [ "$waited" -lt 150 ]; do
    if ip netns exec "$ns" env \
      HOGMAN_STATE_DIR="$state_dir" \
      HOGMAN_NO_SERVICE=1 \
      SSL_CERT_FILE="$TMP_DIR/pki/ssl-bundle.pem" \
      "$HOGMAN_BIN" ${extra_flags:+$extra_flags} --json status 2>/dev/null \
      | python3 -c 'import json, sys; d = json.load(sys.stdin); sys.exit(0 if d.get("daemon_socket_ready") else 1)' 2>/dev/null; then
      return 0
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  die "hogman daemon in $ns failed to become ready within 30s"
}

setup_hogman() {
  log "Enrolling throwaway Hogman pen and starting host + client daemons"
  setup_hogman_pki

  local host_state="$TMP_DIR/hogman-host"
  local client_state="$TMP_DIR/hogman-client"
  mkdir -p "$host_state" "$client_state"
  chmod 0700 "$host_state" "$client_state"

  local rand_hex
  rand_hex="$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
  HOGMAN_PEN_SLUG="bench${rand_hex}"
  local ssl_bundle="$TMP_DIR/pki/ssl-bundle.pem"
  local extra_flags
  extra_flags="$(hogman_global_flags)"

  # 1. Host initializes throwaway pen.
  local init_cmd=(
    "$HOGMAN_BIN"
  )
  [ -n "$extra_flags" ] && init_cmd+=("$extra_flags")
  init_cmd+=(
    "--json" "init"
    "--pen" "$HOGMAN_PEN_SLUG"
    "--apex" "$PEN_APEX"
    "--handle" "benchhost"
    "--device-name" "host"
    "--registry" "$REGISTRY_URL"
    "--relay" "$RELAY_URL"
    "--no-service"
    "--no-browser-setup"
  )
  if [ -n "$CLAIM_CODE_FILE" ]; then
    init_cmd+=("--claim-code-file" "$CLAIM_CODE_FILE")
  elif [ -n "$ADMISSION_VOUCHER_FILE" ]; then
    init_cmd+=("--admission-voucher-file" "$ADMISSION_VOUCHER_FILE")
  fi

  local init_json
  init_json="$(ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "${init_cmd[@]}")"

  local group_id
  group_id="$(printf '%s' "$init_json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["group_id"])')"
  [ -n "$group_id" ] || die "hogman init did not return group_id"

  # 2. Host opens PO Box door.
  local open_json door_key
  open_json="$(ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} --json open --pen "$HOGMAN_PEN_SLUG")"
  door_key="$(printf '%s' "$open_json" | python3 -c 'import json, sys; print(json.load(sys.stdin)["door_key"])')"
  [ -n "$door_key" ] || die "hogman open did not return door_key"

  # 3. Client knocks via stdin (--no-wait).
  printf '%s\n' "$door_key" | ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} knock \
      --stdin --no-wait \
      --handle benchclient \
      --device-name client \
      --registry "$REGISTRY_URL" \
      --no-service --no-browser-setup >/dev/null

  # 4. Host approves client non-interactively.
  printf 'y\n' | ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} approve --pen "$HOGMAN_PEN_SLUG" >/dev/null

  # 5. Client syncs Layer-0 log and GMK.
  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} sync --pen "$HOGMAN_PEN_SLUG" >/dev/null

  # 6. Pre-stage ephemeral single-SAN bundle.json for benchweb so spawn_cached_cert_watcher
  #    loads it cleanly as soon as benchweb is shared.
  HOGMAN_WEB_FQDN="benchweb--${HOGMAN_PEN_SLUG}.${PEN_APEX}"
  issue_ephemeral_share_bundle "$HOGMAN_WEB_FQDN" "$host_state/pens/$group_id/acme"

  # 7. Start host and client daemons.
  ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} daemon >"$TMP_DIR/hogman-host-daemon.log" 2>&1 &
  HOGMAN_HOST_DAEMON_PID="$!"
  track_pid "$HOGMAN_HOST_DAEMON_PID"

  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" \
    HOGMAN_NO_SERVICE=1 \
    SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} daemon >"$TMP_DIR/hogman-client-daemon.log" 2>&1 &
  HOGMAN_CLIENT_DAEMON_PID="$!"
  track_pid "$HOGMAN_CLIENT_DAEMON_PID"

  wait_hogman_daemon_ready "$NS_HOST" "$host_state"
  wait_hogman_daemon_ready "$NS_CLIENT" "$client_state"

  # 8. Publish UDP+TCP listener, web share, and persistent TCP listeners on host.
  ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} listen benchgame "127.0.0.1:$SRV_TCP_PORT" \
      --proto tcp_udp --allow "@benchclient/client" --pen "$HOGMAN_PEN_SLUG" >/dev/null

  ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} share benchweb "http://127.0.0.1:$SRV_HTTP_PORT" \
      --pen "$HOGMAN_PEN_SLUG" --no-wait >/dev/null

  cat >"$TMP_DIR/bench-listeners.toml" <<EOF_TOML
version = 1

[pens.${HOGMAN_PEN_SLUG}.listeners.benchstream]
target = "127.0.0.1:${SRV_TCP_PORT}"
allow = ["@benchclient/client"]

[pens.${HOGMAN_PEN_SLUG}.listeners.benchbulk]
target = "127.0.0.1:${SRV_BULK_PORT}"
allow = ["@benchclient/client"]
EOF_TOML

  ip netns exec "$NS_HOST" env \
    HOGMAN_STATE_DIR="$host_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} apply "$TMP_DIR/bench-listeners.toml" --yes >/dev/null

  # 9. Client syncs newly published shares and listeners.
  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} sync --pen "$HOGMAN_PEN_SLUG" >/dev/null

  # 10. Start client ALPN_STREAM UDP+TCP tunnel (`hogman --json connect benchgame`).
  local game_log="$TMP_DIR/hogman-game.log"
  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} --json connect benchgame --pen "$HOGMAN_PEN_SLUG" \
    >"$game_log" 2>"$TMP_DIR/hogman-game.err" &
  HOGMAN_GAME_PID="$!"
  track_pid "$HOGMAN_GAME_PID"

  local waited=0
  while [ "$waited" -lt 150 ]; do
    if [ -s "$game_log" ]; then
      HOGMAN_GAME_TCP_PORT="$(python3 -c 'import json, sys; raw=open(sys.argv[1]).read().strip(); d=json.loads(raw.splitlines()[0] if raw.startswith("{") and "\n" in raw else raw); print(d["tcp_addr"].rsplit(":",1)[1])' "$game_log" 2>/dev/null || true)"
      HOGMAN_GAME_UDP_PORT="$(python3 -c 'import json, sys; raw=open(sys.argv[1]).read().strip(); d=json.loads(raw.splitlines()[0] if raw.startswith("{") and "\n" in raw else raw); print(d["udp_addr"].rsplit(":",1)[1])' "$game_log" 2>/dev/null || true)"
      if [ -n "$HOGMAN_GAME_TCP_PORT" ] && [ -n "$HOGMAN_GAME_UDP_PORT" ]; then
        break
      fi
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  [ -n "$HOGMAN_GAME_TCP_PORT" ] && [ -n "$HOGMAN_GAME_UDP_PORT" ] \
    || die "hogman connect benchgame failed to publish loopback ports (see $game_log / $TMP_DIR/hogman-game.err)"

  # 11. Start client ALPN_STREAM forwarders (`hogman --json connect`).
  local stream_tcp_log="$TMP_DIR/hogman-stream-tcp.log"
  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} --json connect benchstream \
      --pen "$HOGMAN_PEN_SLUG" --peer "@benchhost/host" \
    >"$stream_tcp_log" 2>"$TMP_DIR/hogman-stream-tcp.err" &
  HOGMAN_STREAM_TCP_PID="$!"
  track_pid "$HOGMAN_STREAM_TCP_PID"

  local stream_bulk_log="$TMP_DIR/hogman-stream-bulk.log"
  ip netns exec "$NS_CLIENT" env \
    HOGMAN_STATE_DIR="$client_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
    "$HOGMAN_BIN" ${extra_flags:+$extra_flags} --json connect benchbulk \
      --pen "$HOGMAN_PEN_SLUG" --peer "@benchhost/host" \
    >"$stream_bulk_log" 2>"$TMP_DIR/hogman-stream-bulk.err" &
  HOGMAN_STREAM_BULK_PID="$!"
  track_pid "$HOGMAN_STREAM_BULK_PID"

  waited=0
  while [ "$waited" -lt 150 ]; do
    if [ -s "$stream_tcp_log" ] && [ -s "$stream_bulk_log" ]; then
      HOGMAN_STREAM_TCP_PORT="$(python3 -c 'import json, sys; raw=open(sys.argv[1]).read().strip(); d=json.loads(raw.splitlines()[0] if raw.startswith("{") and "\n" in raw else raw); print(d["addr"].rsplit(":",1)[1])' "$stream_tcp_log" 2>/dev/null || true)"
      HOGMAN_STREAM_BULK_PORT="$(python3 -c 'import json, sys; raw=open(sys.argv[1]).read().strip(); d=json.loads(raw.splitlines()[0] if raw.startswith("{") and "\n" in raw else raw); print(d["addr"].rsplit(":",1)[1])' "$stream_bulk_log" 2>/dev/null || true)"
      if [ -n "$HOGMAN_STREAM_TCP_PORT" ] && [ -n "$HOGMAN_STREAM_BULK_PORT" ]; then
        break
      fi
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  [ -n "$HOGMAN_STREAM_TCP_PORT" ] && [ -n "$HOGMAN_STREAM_BULK_PORT" ] \
    || die "hogman connect TCP forwarders failed to bind loopback ports"

  # 12. Discover local BlindConnectProxy URL (`hogman proxy-url`).
  waited=0
  while [ "$waited" -lt 75 ]; do
    HOGMAN_PROXY_URL="$(ip netns exec "$NS_CLIENT" env \
      HOGMAN_STATE_DIR="$client_state" HOGMAN_NO_SERVICE=1 SSL_CERT_FILE="$ssl_bundle" \
      "$HOGMAN_BIN" ${extra_flags:+$extra_flags} proxy-url --pen "$HOGMAN_PEN_SLUG" 2>/dev/null | head -n 1 || true)"
    [ -n "$HOGMAN_PROXY_URL" ] && break
    sleep 0.2
    waited=$((waited + 1))
  done
  [ -n "$HOGMAN_PROXY_URL" ] || die "hogman proxy-url did not return a running BlindConnectProxy URL"
  log "Hogman ready: game=${HOGMAN_GAME_TCP_PORT}/${HOGMAN_GAME_UDP_PORT} stream=${HOGMAN_STREAM_TCP_PORT}/${HOGMAN_STREAM_BULK_PORT} proxy=${HOGMAN_PROXY_URL}"
}

# ---------------------------------------------------------------------------
# Per-Profile Execution Drivers
# ---------------------------------------------------------------------------
run_ip_system_profile() {
  local sys_name="$1"
  local target_ip="$2"
  local profile="$3"
  local rtt="$4"
  local loss="$5"
  local sat="$6"
  local mode="$7"
  shift 7
  local pid_args=("$@")

  log "Running system=$sys_name profile=$profile (rtt=${rtt}ms loss=${loss}% sat=${sat} mode=${mode})"

  if [ "$mode" = "nat_rebind" ]; then
    # Verify healthy pre-rebind flow before flushing NAT conntrack.
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" probe --host "$target_ip" --port "$SRV_TCP_PORT" --timeout 15
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
      --workload nat-rebind \
      --system "$sys_name" \
      --profile "$profile" \
      --host "$target_ip" \
      --tcp-port "$SRV_TCP_PORT" \
      --udp-port "$SRV_UDP_PORT" \
      --udp-bytes "$UDP_BYTES" \
      --duration "$DURATION" \
      --rebind-delay 3.0 \
      --rebind-cmd "ip netns exec $NS_NAT conntrack -D" \
      --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
      --out "$RESULTS_JSONL" \
      "${pid_args[@]+"${pid_args[@]}"}" >/dev/null
    return 0
  fi

  local sat_flags=()
  if [ "$sat" -eq 1 ]; then
    sat_flags=("--saturated" "--bulk-port" "$SRV_BULK_PORT" "--bulk-mib" "$BULK_MIB")
  fi

  # Game TCP ticks (20/s) + UDP datagrams (30/s)
  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
    --workload game \
    --system "$sys_name" \
    --profile "$profile" \
    --host "$target_ip" \
    --tcp-port "$SRV_TCP_PORT" \
    --udp-port "$SRV_UDP_PORT" \
    --udp-bytes "$UDP_BYTES" \
    --duration "$DURATION" \
    --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
    --out "$RESULTS_JSONL" \
    "${sat_flags[@]+"${sat_flags[@]}"}" \
    "${pid_args[@]+"${pid_args[@]}"}" >/dev/null

  # Standalone bulk TCP throughput on quiet profiles
  if [ "$sat" -eq 0 ]; then
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
      --workload bulk \
      --system "$sys_name" \
      --profile "$profile" \
      --host "$target_ip" \
      --bulk-port "$SRV_BULK_PORT" \
      --bulk-mib "$BULK_MIB" \
      --duration "$DURATION" \
      --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
      --out "$RESULTS_JSONL" \
      "${pid_args[@]+"${pid_args[@]}"}" >/dev/null
  fi
}

run_hogman_profile() {
  local profile="$1"
  local rtt="$2"
  local loss="$3"
  local sat="$4"
  local mode="$5"

  local game_pids=(
    "--monitor-pid" "$HOGMAN_HOST_DAEMON_PID"
    "--monitor-pid" "$HOGMAN_CLIENT_DAEMON_PID"
    "--monitor-pid" "$HOGMAN_GAME_PID"
  )
  local stream_pids=(
    "--monitor-pid" "$HOGMAN_HOST_DAEMON_PID"
    "--monitor-pid" "$HOGMAN_CLIENT_DAEMON_PID"
    "--monitor-pid" "$HOGMAN_STREAM_TCP_PID"
    "--monitor-pid" "$HOGMAN_STREAM_BULK_PID"
  )
  local web_pids=(
    "--monitor-pid" "$HOGMAN_HOST_DAEMON_PID"
    "--monitor-pid" "$HOGMAN_CLIENT_DAEMON_PID"
  )

  log "Running system=hogman (game/stream/web) profile=$profile (rtt=${rtt}ms loss=${loss}% sat=${sat} mode=${mode})"

  if [ "$mode" = "nat_rebind" ]; then
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" probe --host 127.0.0.1 --port "$HOGMAN_GAME_TCP_PORT" --timeout 15
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
      --workload nat-rebind \
      --system hogman-game \
      --transport alpn-stream-udp \
      --profile "$profile" \
      --host 127.0.0.1 \
      --tcp-port "$HOGMAN_GAME_TCP_PORT" \
      --udp-port "$HOGMAN_GAME_UDP_PORT" \
      --udp-bytes "$UDP_BYTES" \
      --duration "$DURATION" \
      --rebind-delay 3.0 \
      --rebind-cmd "ip netns exec $NS_NAT conntrack -D" \
      --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
      --out "$RESULTS_JSONL" \
      "${game_pids[@]}" >/dev/null
    return 0
  fi

  # 1. hogman-game (unified `ALPN_STREAM` UDP/TCP+UDP low-buffer channel; saturated via concurrent ALPN_STREAM bulk!)
  local game_sat_flags=()
  if [ "$sat" -eq 1 ]; then
    game_sat_flags=("--saturated" "--bulk-host" "127.0.0.1" "--bulk-port" "$HOGMAN_STREAM_BULK_PORT" "--bulk-mib" "$BULK_MIB")
  fi
  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
    --workload game \
    --system hogman-game \
    --transport alpn-stream-udp \
    --profile "$profile" \
    --host 127.0.0.1 \
    --tcp-port "$HOGMAN_GAME_TCP_PORT" \
    --udp-port "$HOGMAN_GAME_UDP_PORT" \
    --udp-bytes "$UDP_BYTES" \
    --duration "$DURATION" \
    --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
    --out "$RESULTS_JSONL" \
    "${game_sat_flags[@]+"${game_sat_flags[@]}"}" \
    "${game_pids[@]}" >/dev/null

  # 2. hogman-stream (`ALPN_STREAM` TCP ticks + 50 MiB bulk throughput)
  local stream_sat_flags=()
  if [ "$sat" -eq 1 ]; then
    stream_sat_flags=("--saturated" "--bulk-host" "127.0.0.1" "--bulk-port" "$HOGMAN_STREAM_BULK_PORT" "--bulk-mib" "$BULK_MIB")
  fi
  ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
    --workload tcp \
    --system hogman-stream \
    --transport alpn-stream \
    --profile "$profile" \
    --host 127.0.0.1 \
    --tcp-port "$HOGMAN_STREAM_TCP_PORT" \
    --duration "$DURATION" \
    --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
    --out "$RESULTS_JSONL" \
    "${stream_sat_flags[@]+"${stream_sat_flags[@]}"}" \
    "${stream_pids[@]}" >/dev/null

  if [ "$sat" -eq 0 ]; then
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
      --workload bulk \
      --system hogman-stream \
      --transport alpn-stream \
      --profile "$profile" \
      --host 127.0.0.1 \
      --bulk-port "$HOGMAN_STREAM_BULK_PORT" \
      --bulk-mib "$BULK_MIB" \
      --duration "$DURATION" \
      --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
      --out "$RESULTS_JSONL" \
      "${stream_pids[@]}" >/dev/null

    # 3. hogman-web (`ALPN_WEB` HTTPS via BlindConnectProxy + ephemeral single-SAN cert)
    ip netns exec "$NS_CLIENT" python3 "$WORKLOAD_PY" run \
      --workload http \
      --system hogman-web \
      --transport alpn-web \
      --profile "$profile" \
      --http-url "https://${HOGMAN_WEB_FQDN}" \
      --http-proxy "$HOGMAN_PROXY_URL" \
      --ca-file "$HOGMAN_BENCH_CA" \
      --bulk-mib "$BULK_MIB" \
      --duration "$DURATION" \
      --mtu "$MTU" --rtt-ms "$rtt" --loss-pct "$loss" \
      --out "$RESULTS_JSONL" \
      "${web_pids[@]}" >/dev/null
  fi
}

# ---------------------------------------------------------------------------
# Main Execution Sequence
# ---------------------------------------------------------------------------
setup_topology
start_workload_server

if csv_contains "$SYSTEMS" "kernel-wg"; then
  setup_kernel_wg
fi
if csv_contains "$SYSTEMS" "wireguard-go"; then
  setup_wireguard_go
fi
if csv_contains "$SYSTEMS" "hogman"; then
  setup_hogman
fi

IFS=',' read -r -a RUN_PROFILES <<< "$PROFILES"
for profile in "${RUN_PROFILES[@]}"; do
  IFS=' ' read -r rtt loss sat mode <<EOF_PROF
$(profile_params "$profile")
EOF_PROF
  apply_netem "$rtt" "$loss"

  if csv_contains "$SYSTEMS" "direct"; then
    run_ip_system_profile "direct" "10.200.1.2" "$profile" "$rtt" "$loss" "$sat" "$mode"
  fi
  if csv_contains "$SYSTEMS" "kernel-wg"; then
    run_ip_system_profile "kernel-wg" "10.200.10.1" "$profile" "$rtt" "$loss" "$sat" "$mode"
  fi
  if csv_contains "$SYSTEMS" "wireguard-go"; then
    run_ip_system_profile "wireguard-go" "10.200.11.1" "$profile" "$rtt" "$loss" "$sat" "$mode" \
      "--monitor-pid" "$WG_GO_HOST_PID" "--monitor-pid" "$WG_GO_CLIENT_PID"
  fi
  if csv_contains "$SYSTEMS" "hogman"; then
    run_hogman_profile "$profile" "$rtt" "$loss" "$sat" "$mode"
  fi
done

log "Generating Markdown and JSON reports in $OUT_DIR"
python3 "$REPORT_PY" "$RESULTS_JSONL" \
  --out-md "$OUT_DIR/summary.md" \
  --out-json "$OUT_DIR/summary.json"

log "Benchmark complete:"
log "  JSONL:   $RESULTS_JSONL"
log "  Summary: $OUT_DIR/summary.md"
log "  JSON:    $OUT_DIR/summary.json"
