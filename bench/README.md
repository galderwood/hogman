# Hogman Reproducible Linux `ip netns` + `tc netem` Benchmark Suite

This directory contains a self-contained, reproducible benchmark suite that measures the unmodified shipped `hogman` binary against three baselines on identical Linux network namespaces with controlled latency, packet loss, NAT masquerading, concurrent bulk downloads, and NAT conntrack flushes.

It uses Python 3 standard library only (`bench/workload.py`, `bench/report.py`) and standard Linux networking tools (`bench/run-bench.sh`) with zero third-party `pip` dependencies.

## What It Measures

Four systems run across the same 4-namespace RFC 1918 (`10.200.0.0/16`) topology:

```text
bench-client (10.200.3.2/24)
  <-> bench-nat  (10.200.3.1/24 | iptables MASQUERADE | 10.200.2.2/24)
  <-> bench-wan  (10.200.2.1/24 | symmetric tc netem  | 10.200.1.1/24)
  <-> bench-host (10.200.1.2/24)
```

1. **`direct`** — unencrypted TCP/UDP/bulk directly across the NAT/WAN namespaces (wire floor).
2. **`kernel-wg`** — Linux kernel WireGuard (`ip link add wg0 type wireguard`, `10.200.10.1/24 <-> 10.200.10.2/24`, runtime-generated ephemeral keys).
3. **`wireguard-go`** — userspace WireGuard TUN (`wireguard-go`, `10.200.11.1/24 <-> 10.200.11.2/24`, runtime-generated ephemeral keys).
4. **`hogman`** — unmodified shipped `hogman` binary in isolated `0700` throwaway `HOGMAN_STATE_DIR`s (`HOGMAN_NO_SERVICE=1`), measuring all three Hogman transports:
   - **`hogman-game`**: unified `ALPN_STREAM` UDP+TCP mode (`hogman listen ... --proto tcp_udp` + `hogman --json connect`) — 20/s TCP ticks (Minecraft-style) + 30/s UDP datagrams (Valheim/Bedrock-style, `1300 B` at 1500 MTU or `1200 B` at 1280 MTU), including concurrent bulk saturation over `ALPN_STREAM` and `conntrack -D` NAT rebind recovery.
   - **`hogman-stream`**: `ALPN_STREAM` (persistent listeners via `hogman apply` + `hogman --json connect`) — 20/s TCP ticks + 50 MiB bulk throughput.
   - **`hogman-web`**: `ALPN_WEB` (`hogman share ... --no-wait` with a runtime-generated ephemeral single-SAN `bundle.json` loaded by `spawn_cached_cert_watcher` + `BlindConnectProxy` via `hogman proxy-url`) — HTTPS `/ping` TTFB/RTT + 50 MiB HTTPS bulk download throughput.

### Network Profiles

| Profile | Simulated RTT | Round-Trip Loss | Concurrent 50 MiB Bulk Saturation | Extra Event |
| --- | ---: | ---: | :---: | --- |
| `clean_20ms_quiet` | 20 ms | 0% | No | — |
| `clean_20ms_saturated` | 20 ms | 0% | Yes | — |
| `clean_50ms_quiet` | 50 ms | 0% | No | — |
| `clean_50ms_saturated` | 50 ms | 0% | Yes | — |
| `lossy_3pct_50ms_quiet` | 50 ms | 3% | No | — |
| `lossy_3pct_50ms_saturated` | 50 ms | 3% | Yes | — |
| `nat_rebind_conntrack` | 20 ms | 0% | No | `ip netns exec bench-nat conntrack -D` |

`tc qdisc replace dev ... root netem delay <rtt/2>ms loss <loss/2>%` is applied symmetrically to both transit interfaces (`veth-wan-h` and `veth-wan-n`) inside `bench-wan`.

## Prerequisites (Ubuntu / Debian Linux)

Install standard Linux networking and crypto packages:

```bash
sudo apt-get update
sudo apt-get install -y \
  iproute2 \
  iptables \
  conntrack \
  wireguard-tools \
  wireguard-go \
  openssl \
  python3
```

You also need:

- An unmodified `hogman` release binary (e.g., `/usr/local/bin/hogman` or `./target/release/hogman`).
- A **non-production** registry and V3 `iroh-relay` reachable from `bench-host` and `bench-client`:
  - **Option A (fully offline isolated host):** run a local bench registry and V3 `iroh-relay` bound inside `bench-wan` (`10.200.1.1`) using an ephemeral CA cert passed via `--ca-cert`, with `--registry-url https://registry.bench.internal:8443 --relay-url https://relay.bench.internal:8443`.
  - **Option B (non-production dev control plane):** point `--registry-url` and `--relay-url` at a non-production dev instance with `--claim-code-file <0600-file>` (or `--admission-voucher-file <0600-file>`) and `--registry-ip ""` so normal DNS resolves the dev host.

## Safety Boundaries

- **No-uplink namespace topology (primary isolation safety property):** the four benchmark namespaces (`bench-host`, `bench-wan`, `bench-nat`, `bench-client`) are wired strictly to each other over private RFC 1918 (`10.200.0.0/16`) veth links with no external uplink or route into the host's root namespace. **The no-uplink namespace topology is the primary isolation safety property** — operators must never add a root-namespace route or NAT uplink to reach staging or production.
- **Fail-closed production & public-IP guard:** `bench/run-bench.sh` runs `bench/workload.py safety-check` before touching root or namespaces. Any URL or `--apex` matching `hogman.network`, `hogpen.network`, `hogman-1`, or `derp1` (any case or subdomain), or any IP literal outside loopback (`127.0.0.0/8`, `::1`), RFC 1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and RFC 5737 test-net (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) — including public IPv4/IPv6 literals and RFC 6598 CGNAT addresses — is rejected with a non-zero exit code.
- **No committed secrets or overlay IPs:** all WireGuard keypairs, bench CA/leaf certs, and throwaway `HOGMAN_STATE_DIR` pens are generated strictly at runtime under `/tmp/hogman-bench-XXXXXX` (mode `0700`) and removed unconditionally by `trap cleanup EXIT`.
- **Pre-existing namespace guard & scoped cleanup:** `bench/run-bench.sh` checks `ip netns list` before setup (and during Linux `--dry-run`) and fails closed if any `bench-host`, `bench-wan`, `bench-nat`, or `bench-client` namespace already exists unless `--force-clean` is explicitly passed. `trap cleanup EXIT` kills child processes and only deletes namespaces and `/etc/netns/bench-*` directories created by the current run, so a fail-closed abort never destroys pre-existing namespaces.

## Running the Benchmark

### 1. Dry-run and Unit Tests (No Root, macOS or Linux)

Verify safety checks, topology planning, metrics math, loopback TCP/UDP/bulk/HTTP-CONNECT-proxy workloads, and report rendering without root:

```bash
python3 -m unittest discover -v -s bench/tests
bash -n bench/run-bench.sh
bench/run-bench.sh --dry-run \
  --registry-url https://registry.bench.internal:8443 \
  --relay-url https://relay.bench.internal:8443
```

### 2. Detached Native Linux Run (Recommended for Full Runs)

Run full multi-profile benchmarks detached on an always-on Linux host so an SSH disconnect or laptop sleep never interrupts measurements:

```bash
# Using systemd-run (preferred on systemd hosts):
sudo systemd-run --unit=hogman-bench --property=WorkingDirectory="$PWD" \
  /usr/bin/env bash bench/run-bench.sh \
    --hogman-bin /usr/local/bin/hogman \
    --registry-url https://registry.bench.internal:8443 \
    --relay-url https://relay.bench.internal:8443 \
    --ca-cert /etc/hogman-bench/ca.pem \
    --duration 15 \
    --bulk-mib 50 \
    --out-dir /var/tmp/hogman-bench-run1

journalctl -u hogman-bench -f
```

Or with `nohup`:

```bash
sudo nohup bash bench/run-bench.sh \
  --hogman-bin /usr/local/bin/hogman \
  --registry-url https://registry.bench.internal:8443 \
  --relay-url https://relay.bench.internal:8443 \
  --ca-cert /etc/hogman-bench/ca.pem \
  --out-dir /var/tmp/hogman-bench-run1 \
  >/var/tmp/hogman-bench-run1.log 2>&1 &
```

To run only the three non-Hogman baselines (`direct`, `kernel-wg`, `wireguard-go`) without needing a registry/relay:

```bash
sudo bash bench/run-bench.sh \
  --systems direct,kernel-wg,wireguard-go \
  --out-dir /var/tmp/baseline-run1
```

To test constrained `1280 B` MTU links (`1200 B` UDP payloads):

```bash
sudo bash bench/run-bench.sh --mtu 1280 --out-dir /var/tmp/hogman-bench-mtu1280 ...
```

## Output Files

Every run writes three files into `--out-dir`:

- `results.jsonl` — raw provenance (`run_metadata`) plus one structured JSONL measurement record per `(profile, system, workload)` with `min_ms`, `p50_ms`, `p95_ms`, `p99_ms`, `max_ms`, `mean_ms`, `jitter_ms` (RFC 3550 mean absolute consecutive RTT difference), `stutters_gt_150ms` (count + %), `sent`, `received`, `delivery_pct`, `throughput_mbps`, `cpu_pct`, `peak_rss_kib`, and `rebind` recovery stats.
- `summary.md` — full Markdown report generated by `bench/report.py` with the provenance block, complete per-profile tables (all percentiles, never cherry-picked), and a data-backed "Where Each System Wins" summary.
- `summary.json` — structured JSON representation of the same report for downstream analysis.

You can re-render reports from any saved JSONL file at any time:

```bash
python3 bench/report.py /var/tmp/hogman-bench-run1/results.jsonl \
  --out-md /var/tmp/hogman-bench-run1/summary.md \
  --out-json /var/tmp/hogman-bench-run1/summary.json
```

## Interpreting Results Honestly

No single transport wins every metric:

- **Where Kernel WireGuard (`kernel-wg`) typically wins:** raw encrypted bulk throughput (`Mbps`), lowest CPU % and zero userspace tunnel daemon RSS, and the lowest quiet-link latency/jitter floor among encrypted transports because packets stay inside the Linux kernel dataplane.
- **Where Hogman (`hogman-game`, `hogman-stream`, `hogman-web`) typically wins:** zero-root / zero-virtual-NIC operation with per-port blast radius, lower game tick tail latency (`p99`, `max`, `>150ms` stutters) under concurrent downloads because `hogman-game` uses a separate low-buffer `ALPN_STREAM` QUIC connection instead of sharing a single FIFO L3 tunnel queue, RFC 9002 QUIC loss recovery on lossy links vs userspace TCP over `wireguard-go`, and clean NAT rebind recovery without dropping the game session.
- **Where `direct` stands:** unencrypted, unauthenticated wire floor; direct TCP connections stall or require reconnect on `conntrack -D` NAT flushes.

Always publish the full `results.jsonl` and `summary.md` together — including `p95`, `p99`, `max`, `>150ms` stutters, throughput, CPU %, and RSS — so readers can inspect every trade-off directly.
