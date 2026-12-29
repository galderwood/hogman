#!/usr/bin/env python3
"""Pure Python 3 stdlib workload generator, metrics collector, and safety gate
for the Hogman reproducible Linux `ip netns` + `tc netem` benchmark suite.

Subcommands:
  server        Run TCP tick echo, UDP datagram echo, bulk TCP sink/source,
                and local HTTP/1.1 bulk/ping responder.
  run           Run one deterministic benchmark measurement (game TCP+UDP ticks,
                bulk throughput, concurrent saturated load, NAT conntrack-rebind
                recovery, or HTTPS via HTTP CONNECT proxy) and append structured
                JSONL records with full latency/jitter/stutter/throughput/CPU/RSS
                metrics.
  probe         Wait deterministically until a target TCP port accepts connections.
  safety-check  Fail closed if any supplied registry/relay/apex targets production.
  metadata      Collect and emit a `run_metadata` provenance JSONL record.

Zero external Python dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import http.server
import ipaddress
import json
import math
import os
import platform
import shlex
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

MAGIC_TCP = 0x4847544B  # b"HGTK"
MAGIC_UDP = 0x48475544  # b"HGUD"
HEADER_FMT = "!IIIQ"
HEADER_SIZE = struct.calcsize(HEADER_FMT)  # 20 bytes

BULK_MAGIC = b"HGBK"
BULK_REQ_FMT = "!4sBQ"
BULK_REQ_SIZE = struct.calcsize(BULK_REQ_FMT)  # 13 bytes
BULK_DIR_DOWNLOAD = 1
BULK_DIR_UPLOAD = 2
BULK_CHUNK_BYTES = 65536
BULK_CHUNK_DATA = (b"HOGMAN-BENCH-PAYLOAD-0123456789ABCDEF" * 2048)[:BULK_CHUNK_BYTES]

STUTTER_THRESHOLD_MS = 150.0

FORBIDDEN_PROD_DOMAINS: Tuple[str, ...] = (
    "hogman.network",
    "hogpen.network",
)
FORBIDDEN_PROD_LABELS: Tuple[str, ...] = (
    "hogman-1",
    "derp1",
)
ALLOWED_URL_SCHEMES = frozenset({"http", "https"})

# Fail-closed IP literal allowlist: loopback, RFC 1918 private, and RFC 5737 test-net only.
ALLOWED_IPV4_NETWORKS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
ALLOWED_IPV6_NETWORKS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::1/128"),
)
# RFC 6598 shared address space (CGNAT), constructed numerically.
CGNAT_IPV4_NETWORK = ipaddress.IPv4Network(((100 << 24) | (64 << 16), 10))


def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _round_opt(val: Optional[float], digits: int = 3) -> Optional[float]:
    if val is None or math.isnan(val) or math.isinf(val):
        return None
    return round(val, digits)


def percentile(sorted_vals: Sequence[float], pct: float) -> Optional[float]:
    """Linearly interpolated percentile (0..100) on pre-sorted values."""
    n = len(sorted_vals)
    if n == 0:
        return None
    if n == 1:
        return float(sorted_vals[0])
    rank = (pct / 100.0) * (n - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = rank - lo
    return float(sorted_vals[lo] + frac * (sorted_vals[hi] - sorted_vals[lo]))


def compute_rfc3550_jitter_ms(samples_in_arrival_order: Sequence[float]) -> Optional[float]:
    """Mean absolute consecutive RTT difference (ms) in arrival order."""
    if not samples_in_arrival_order:
        return None
    if len(samples_in_arrival_order) < 2:
        return 0.0
    diffs = [
        abs(samples_in_arrival_order[i] - samples_in_arrival_order[i - 1])
        for i in range(1, len(samples_in_arrival_order))
    ]
    return sum(diffs) / len(diffs)


def summarize_latencies(
    samples_ms: Sequence[float],
    *,
    sent: int,
    stutter_threshold_ms: float = STUTTER_THRESHOLD_MS,
) -> Dict[str, Any]:
    """Compute complete honest latency statistics without cherry-picking."""
    received = len(samples_ms)
    delivery_pct = (100.0 * received / sent) if sent > 0 else None
    if received == 0:
        return {
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "mean_ms": None,
            "jitter_ms": None,
            "stutters_gt_150ms": 0,
            "stutters_gt_150ms_pct": None,
            "sent": sent,
            "received": 0,
            "delivery_pct": _round_opt(delivery_pct, 2),
        }

    ordered = sorted(samples_ms)
    stutters = sum(1 for x in ordered if x > stutter_threshold_ms)
    stutter_pct = 100.0 * stutters / received
    return {
        "min_ms": _round_opt(ordered[0], 3),
        "p50_ms": _round_opt(percentile(ordered, 50.0), 3),
        "p95_ms": _round_opt(percentile(ordered, 95.0), 3),
        "p99_ms": _round_opt(percentile(ordered, 99.0), 3),
        "max_ms": _round_opt(ordered[-1], 3),
        "mean_ms": _round_opt(sum(ordered) / received, 3),
        "jitter_ms": _round_opt(compute_rfc3550_jitter_ms(samples_ms), 3),
        "stutters_gt_150ms": stutters,
        "stutters_gt_150ms_pct": _round_opt(stutter_pct, 2),
        "sent": sent,
        "received": received,
        "delivery_pct": _round_opt(delivery_pct, 2),
    }


def check_hostname_safety(raw_host: str, label: str = "host") -> Optional[str]:
    """Return an error reason if `raw_host` targets production or a disallowed IP literal."""
    host = raw_host.strip().lower().rstrip(".")
    if not host:
        return f"{label}: empty hostname rejected (fail closed)"
    if any(ch.isspace() for ch in host):
        return f"{label}: whitespace in hostname {raw_host!r} rejected (fail closed)"

    # Parse IP literals (stripping IPv6 brackets when passed directly, e.g. "[::1]").
    bracketed = host.startswith("[") and host.endswith("]")
    ip_candidate = host[1:-1] if bracketed else host
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
    except ValueError:
        if bracketed or "[" in host or "]" in host:
            return f"{label}: malformed bracketed IP literal {raw_host!r} rejected (fail closed)"
        ip_obj = None

    if ip_obj is not None:
        if bracketed and not isinstance(ip_obj, ipaddress.IPv6Address):
            return f"{label}: non-IPv6 bracketed literal {raw_host!r} rejected (fail closed)"
        mapped = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            else None
        )
        v4_for_cgnat = (
            mapped
            if mapped is not None
            else (ip_obj if isinstance(ip_obj, ipaddress.IPv4Address) else None)
        )
        if v4_for_cgnat is not None and v4_for_cgnat in CGNAT_IPV4_NETWORK:
            return (
                f"{label}: RFC 6598 CGNAT IP literal {raw_host!r} rejected "
                "(only loopback, RFC 1918 private, or RFC 5737 test-net IP literals are allowed)"
            )
        allowed_nets = (
            ALLOWED_IPV4_NETWORKS
            if isinstance(ip_obj, ipaddress.IPv4Address)
            else ALLOWED_IPV6_NETWORKS
        )
        if not any(ip_obj in net for net in allowed_nets):
            return (
                f"{label}: public or disallowed IP literal {raw_host!r} rejected "
                "(only loopback, RFC 1918 private, or RFC 5737 test-net IP literals are allowed)"
            )
        return None

    for domain in FORBIDDEN_PROD_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return (
                f"{label}: production domain {domain!r} matched by {raw_host!r} "
                "(benchmarking production is forbidden)"
            )

    parts = [p for p in host.split(".") if p]
    for prod_label in FORBIDDEN_PROD_LABELS:
        if host == prod_label or prod_label in parts:
            return (
                f"{label}: production host label {prod_label!r} matched by {raw_host!r} "
                "(benchmarking production is forbidden)"
            )

    return None


def check_url_safety(raw_url: str, label: str = "url") -> Optional[str]:
    """Validate URL syntax, scheme, and fail-closed production/public-IP denylist."""
    trimmed = raw_url.strip()
    if not trimmed:
        return f"{label}: empty URL rejected (fail closed)"
    try:
        parsed = urllib.parse.urlparse(trimmed)
        hostname = parsed.hostname
    except ValueError as exc:
        return f"{label}: malformed URL {raw_url!r} rejected ({exc})"
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        return f"{label}: unsupported URL scheme {scheme!r} in {raw_url!r} (expected http/https)"
    if not hostname:
        return f"{label}: missing hostname in URL {raw_url!r} (fail closed)"
    return check_hostname_safety(hostname, label=label)


# ---------------------------------------------------------------------------
# Linux /proc process CPU % and peak RSS sampler (graceful None on non-Linux)
# ---------------------------------------------------------------------------


def _read_proc_stat_ticks(pid: int) -> Optional[int]:
    """Return utime + stime in clock ticks for `pid` from Linux /proc/<pid>/stat."""
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        raw = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0:
        return None
    rest = raw[rparen + 2 :].split()
    # After `(comm)`, rest[0] is state (field 3), utime is field 14 -> index 11,
    # stime is field 15 -> index 12.
    if len(rest) <= 12:
        return None
    try:
        return int(rest[11]) + int(rest[12])
    except ValueError:
        return None


def _read_proc_rss_kib(pid: int) -> Optional[int]:
    """Return VmRSS in KiB for `pid` from Linux /proc/<pid>/status."""
    status_path = Path(f"/proc/{pid}/status")
    try:
        raw = status_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in raw.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2:
                try:
                    return int(parts[1])
                except ValueError:
                    return None
    return None


class ProcessResourceSampler:
    """Samples Linux /proc CPU ticks and VmRSS KiB across monitored PIDs."""

    def __init__(self, pids: Sequence[int], interval_s: float = 0.25) -> None:
        self.pids: List[int] = sorted(set(p for p in pids if p > 0))
        self.interval_s = max(0.05, interval_s)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._supported = bool(self.pids) and sys.platform.startswith("linux") and Path("/proc").is_dir()
        self._clk_tck: float = 100.0
        if self._supported:
            try:
                self._clk_tck = float(os.sysconf("SC_CLK_TCK"))
            except (AttributeError, OSError, ValueError):
                self._clk_tck = 100.0
        self._start_wall: float = 0.0
        self._end_wall: float = 0.0
        self._start_ticks: Dict[int, int] = {}
        self._last_ticks: Dict[int, int] = {}
        self._peak_rss_by_pid: Dict[int, int] = {}
        self._peak_total_rss_kib: Optional[int] = None

    def _sample_once(self) -> None:
        total_rss = 0
        any_rss = False
        for pid in self.pids:
            ticks = _read_proc_stat_ticks(pid)
            if ticks is not None:
                if pid not in self._start_ticks:
                    self._start_ticks[pid] = ticks
                self._last_ticks[pid] = ticks
            rss = _read_proc_rss_kib(pid)
            if rss is not None:
                any_rss = True
                total_rss += rss
                prev = self._peak_rss_by_pid.get(pid, 0)
                if rss > prev:
                    self._peak_rss_by_pid[pid] = rss
        if any_rss:
            if self._peak_total_rss_kib is None or total_rss > self._peak_total_rss_kib:
                self._peak_total_rss_kib = total_rss

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_s):
            self._sample_once()

    def start(self) -> None:
        if not self._supported:
            return
        self._start_wall = time.monotonic()
        self._sample_once()
        self._thread = threading.Thread(target=self._loop, name="proc-sampler", daemon=True)
        self._thread.start()

    def stop(self) -> Tuple[Optional[float], Optional[int]]:
        if not self._supported:
            return None, None
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._sample_once()
        self._end_wall = time.monotonic()

        wall = self._end_wall - self._start_wall
        cpu_pct: Optional[float] = None
        if wall > 0 and self._start_ticks:
            delta_ticks = 0
            any_delta = False
            for pid, start_t in self._start_ticks.items():
                end_t = self._last_ticks.get(pid)
                if end_t is not None and end_t >= start_t:
                    delta_ticks += end_t - start_t
                    any_delta = True
            if any_delta:
                cpu_secs = delta_ticks / self._clk_tck
                cpu_pct = _round_opt(100.0 * cpu_secs / wall, 2)

        return cpu_pct, self._peak_total_rss_kib


# ---------------------------------------------------------------------------
# Workload Server (TCP tick echo, UDP datagram echo, Bulk TCP, HTTP/1.1)
# ---------------------------------------------------------------------------


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (OSError, socket.timeout):
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


class _ReusableTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _TcpTickHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        while True:
            hdr = _recv_exact(conn, HEADER_SIZE)
            if hdr is None:
                return
            magic, _seq, frame_len, _send_ns = struct.unpack(HEADER_FMT, hdr)
            if magic != MAGIC_TCP or frame_len < HEADER_SIZE or frame_len > 65536:
                return
            rem = frame_len - HEADER_SIZE
            rest = b""
            if rem > 0:
                got = _recv_exact(conn, rem)
                if got is None:
                    return
                rest = got
            try:
                conn.sendall(hdr + rest)
            except OSError:
                return


class _BulkTcpHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        while True:
            req = _recv_exact(conn, BULK_REQ_SIZE)
            if req is None:
                return
            magic, direction, total_bytes = struct.unpack(BULK_REQ_FMT, req)
            if magic != BULK_MAGIC or total_bytes == 0 or total_bytes > 2 * 1024 * 1024 * 1024:
                return
            if direction == BULK_DIR_DOWNLOAD:
                remaining = total_bytes
                while remaining > 0:
                    to_send = BULK_CHUNK_BYTES if remaining >= BULK_CHUNK_BYTES else remaining
                    try:
                        conn.sendall(BULK_CHUNK_DATA[:to_send])
                    except OSError:
                        return
                    remaining -= to_send
            elif direction == BULK_DIR_UPLOAD:
                received = 0
                while received < total_bytes:
                    want = min(BULK_CHUNK_BYTES, total_bytes - received)
                    try:
                        chunk = conn.recv(want)
                    except OSError:
                        return
                    if not chunk:
                        return
                    received += len(chunk)
                try:
                    conn.sendall(struct.pack("!Q", received))
                except OSError:
                    return
            else:
                return


class _UdpEchoServer:
    def __init__(self, bind_ip: str, port: int) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, port))
        self.sock.settimeout(0.25)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="udp-echo", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) >= HEADER_SIZE:
                magic = struct.unpack("!I", data[:4])[0]
                if magic == MAGIC_UDP:
                    try:
                        self.sock.sendto(data, addr)
                    except OSError:
                        pass

    def shutdown(self) -> None:
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class _BenchHttpHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/ping":
            body = b"P" * 64
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/blob":
            qs = urllib.parse.parse_qs(parsed.query)
            raw_bytes = qs.get("bytes", ["52428800"])[0]
            try:
                total = int(raw_bytes)
            except ValueError:
                self.send_error(400, "invalid bytes parameter")
                return
            if total < 0 or total > 512 * 1024 * 1024:
                self.send_error(400, "bytes out of range")
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(total))
            self.end_headers()
            remaining = total
            while remaining > 0:
                to_send = BULK_CHUNK_BYTES if remaining >= BULK_CHUNK_BYTES else remaining
                try:
                    self.wfile.write(BULK_CHUNK_DATA[:to_send])
                except OSError:
                    return
                remaining -= to_send
            return

        self.send_error(404, "not found")


class _ReusableHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def cmd_server(args: argparse.Namespace) -> int:
    tcp_srv = _ReusableTCPServer((args.bind, args.tcp_port), _TcpTickHandler)
    actual_tcp = tcp_srv.server_address[1]

    udp_srv = _UdpEchoServer(args.bind, args.udp_port)
    actual_udp = udp_srv.port

    bulk_srv = _ReusableTCPServer((args.bind, args.bulk_port), _BulkTcpHandler)
    actual_bulk = bulk_srv.server_address[1]

    http_srv: Optional[_ReusableHTTPServer] = None
    actual_http: Optional[int] = None
    if args.http_port is not None and args.http_port >= 0:
        http_srv = _ReusableHTTPServer((args.bind, args.http_port), _BenchHttpHandler)
        actual_http = http_srv.server_address[1]

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    threads = [
        threading.Thread(target=tcp_srv.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True),
        threading.Thread(target=bulk_srv.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True),
    ]
    if http_srv is not None:
        threads.append(
            threading.Thread(
                target=http_srv.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True
            )
        )

    udp_srv.start()
    for t in threads:
        t.start()

    ready_info = {
        "bind": args.bind,
        "pid": os.getpid(),
        "tcp_port": actual_tcp,
        "udp_port": actual_udp,
        "bulk_port": actual_bulk,
        "http_port": actual_http,
    }
    if args.ready_file:
        ready_path = Path(args.ready_file)
        tmp_path = ready_path.with_suffix(ready_path.suffix + ".tmp")
        tmp_path.write_text(json.dumps(ready_info) + "\n", encoding="utf-8")
        os.replace(tmp_path, ready_path)

    print(json.dumps(ready_info), flush=True)

    try:
        while not stop_event.wait(0.25):
            pass
    finally:
        tcp_srv.shutdown()
        tcp_srv.server_close()
        bulk_srv.shutdown()
        bulk_srv.server_close()
        udp_srv.shutdown()
        if http_srv is not None:
            http_srv.shutdown()
            http_srv.server_close()

    return 0


# ---------------------------------------------------------------------------
# Client Workload Runners
# ---------------------------------------------------------------------------


def _run_bulk_transfer_once(
    host: str,
    port: int,
    total_bytes: int,
    timeout_s: float = 30.0,
    stop_event: Optional[threading.Event] = None,
) -> Tuple[int, float]:
    """Download `total_bytes` from bulk TCP server; returns (bytes_read, elapsed_s)."""
    t0 = time.monotonic()
    got = 0
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        sock.sendall(struct.pack(BULK_REQ_FMT, BULK_MAGIC, BULK_DIR_DOWNLOAD, total_bytes))
        while got < total_bytes:
            if stop_event is not None and stop_event.is_set():
                break
            want = min(BULK_CHUNK_BYTES, total_bytes - got)
            chunk = sock.recv(want)
            if not chunk:
                break
            got += len(chunk)
    elapsed = max(1e-9, time.monotonic() - t0)
    return got, elapsed


def _start_saturation_workers(
    *,
    bulk_host: str,
    bulk_port: int,
    bulk_bytes: int,
    concurrency: int,
    stop_event: threading.Event,
) -> Tuple[List[threading.Thread], Dict[str, Any]]:
    stats_lock = threading.Lock()
    stats: Dict[str, Any] = {
        "bytes": 0,
        "start_mono": time.monotonic(),
        "errors": 0,
    }

    def _worker() -> None:
        while not stop_event.is_set():
            try:
                got, _elapsed = _run_bulk_transfer_once(
                    bulk_host,
                    bulk_port,
                    bulk_bytes,
                    timeout_s=15.0,
                    stop_event=stop_event,
                )
                with stats_lock:
                    stats["bytes"] += got
                if got == 0:
                    time.sleep(0.05)
            except OSError:
                with stats_lock:
                    stats["errors"] += 1
                if stop_event.wait(0.1):
                    break

    workers: List[threading.Thread] = []
    for idx in range(max(1, concurrency)):
        t = threading.Thread(target=_worker, name=f"sat-bulk-{idx}", daemon=True)
        t.start()
        workers.append(t)
    return workers, stats


def _stop_saturation_workers(
    stop_event: threading.Event,
    workers: Sequence[threading.Thread],
    stats: Dict[str, Any],
) -> Optional[float]:
    stop_event.set()
    for t in workers:
        t.join(timeout=5.0)
    elapsed = max(1e-9, time.monotonic() - stats["start_mono"])
    total_bytes = stats["bytes"]
    if total_bytes <= 0:
        return None
    return _round_opt((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)


def measure_tcp_ticks(
    host: str,
    port: int,
    *,
    duration_s: float,
    rate_hz: float = 20.0,
    payload_bytes: int = 64,
    drain_s: float = 1.5,
) -> Dict[str, Any]:
    """Send paced TCP ticks (`20/s`, `TCP_NODELAY`) and collect per-tick RTT."""
    frame_bytes = max(HEADER_SIZE, payload_bytes)
    pad = b"\x5a" * (frame_bytes - HEADER_SIZE)
    interval_s = 1.0 / max(1.0, rate_hz)
    target_ticks = max(1, int(round(duration_s * rate_hz)))

    samples_ms: List[float] = []
    recv_times_ns: List[int] = []
    recv_done = threading.Event()
    send_done = threading.Event()
    sent_count = 0

    try:
        sock = socket.create_connection((host, port), timeout=10.0)
    except OSError as exc:
        res = summarize_latencies([], sent=target_ticks)
        res["error"] = f"tcp connect failed: {exc}"
        return res

    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    sock.settimeout(0.5)

    def _recv_exact_interruptible(n: int, stop_after: Callable[[], bool]) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            if stop_after():
                return None
            try:
                chunk = sock.recv(n - len(buf))
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _receiver_clean() -> None:
        drain_deadline: Optional[float] = None

        def _should_stop() -> bool:
            nonlocal drain_deadline
            if not send_done.is_set():
                return False
            if len(samples_ms) >= sent_count:
                return True
            if drain_deadline is None:
                drain_deadline = time.monotonic() + drain_s
            return time.monotonic() >= drain_deadline

        while not _should_stop():
            hdr = _recv_exact_interruptible(HEADER_SIZE, _should_stop)
            if hdr is None:
                break
            magic, _seq, flen, send_ns = struct.unpack(HEADER_FMT, hdr)
            if magic != MAGIC_TCP or flen != frame_bytes:
                break
            if flen > HEADER_SIZE:
                rest = _recv_exact_interruptible(flen - HEADER_SIZE, _should_stop)
                if rest is None:
                    break
            now_ns = time.monotonic_ns()
            samples_ms.append((now_ns - send_ns) / 1_000_000.0)
            recv_times_ns.append(now_ns)
        recv_done.set()

    recv_thread = threading.Thread(target=_receiver_clean, name="tcp-tick-recv", daemon=True)
    recv_thread.start()

    start_mono = time.monotonic()
    send_error: Optional[str] = None
    try:
        for seq in range(target_ticks):
            next_t = start_mono + seq * interval_s
            now = time.monotonic()
            if next_t > now:
                time.sleep(next_t - now)
            send_ns = time.monotonic_ns()
            frame = struct.pack(HEADER_FMT, MAGIC_TCP, seq, frame_bytes, send_ns) + pad
            try:
                sock.sendall(frame)
                sent_count += 1
            except OSError as exc:
                send_error = f"tcp send failed at seq {seq}: {exc}"
                break
    finally:
        send_done.set()
        recv_thread.join(timeout=drain_s + 2.0)
        try:
            sock.close()
        except OSError:
            pass

    summary = summarize_latencies(samples_ms, sent=max(sent_count, target_ticks))
    if send_error:
        summary["error"] = send_error
    return summary


def measure_udp_datagrams(
    host: str,
    port: int,
    *,
    duration_s: float,
    rate_hz: float = 30.0,
    payload_bytes: int = 1200,
    drain_s: float = 1.5,
) -> Dict[str, Any]:
    """Send paced sequenced UDP datagrams (`30/s`) and measure RTT, jitter, delivery %."""
    frame_bytes = max(HEADER_SIZE, payload_bytes)
    pad = b"\x6b" * (frame_bytes - HEADER_SIZE)
    interval_s = 1.0 / max(1.0, rate_hz)
    target_dgrams = max(1, int(round(duration_s * rate_hz)))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.2)
    sock.connect((host, port))

    samples_ms: List[float] = []
    seen_seqs: set[int] = set()
    send_done = threading.Event()
    sent_count = 0

    def _receiver() -> None:
        drain_deadline: Optional[float] = None
        while True:
            if send_done.is_set():
                if len(seen_seqs) >= sent_count:
                    break
                if drain_deadline is None:
                    drain_deadline = time.monotonic() + drain_s
                elif time.monotonic() >= drain_deadline:
                    break
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                # ICMP port unreachable or transient socket error; keep listening until done
                if send_done.is_set():
                    break
                continue
            if len(data) < HEADER_SIZE:
                continue
            magic, seq, _flen, send_ns = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])
            if magic != MAGIC_UDP or seq in seen_seqs:
                continue
            seen_seqs.add(seq)
            now_ns = time.monotonic_ns()
            samples_ms.append((now_ns - send_ns) / 1_000_000.0)

    recv_thread = threading.Thread(target=_receiver, name="udp-dgram-recv", daemon=True)
    recv_thread.start()

    start_mono = time.monotonic()
    try:
        for seq in range(target_dgrams):
            next_t = start_mono + seq * interval_s
            now = time.monotonic()
            if next_t > now:
                time.sleep(next_t - now)
            send_ns = time.monotonic_ns()
            dgram = struct.pack(HEADER_FMT, MAGIC_UDP, seq, frame_bytes, send_ns) + pad
            try:
                sock.send(dgram)
                sent_count += 1
            except OSError:
                sent_count += 1
    finally:
        send_done.set()
        recv_thread.join(timeout=drain_s + 2.0)
        try:
            sock.close()
        except OSError:
            pass

    return summarize_latencies(samples_ms, sent=max(sent_count, target_dgrams))


def _compute_rebind_blackout(
    recv_times_mono: Sequence[float],
    trigger_mono: float,
    end_mono: float,
    nominal_interval_s: float,
) -> Dict[str, Any]:
    """Compute blackout duration (ms) across a NAT rebind trigger timestamp.

    Measures the longest gap between consecutive successful echo replies
    overlapping or following `trigger_mono`, minus one nominal probe interval
    (floored at 0.0 ms). If no replies arrive after `trigger_mono`, reports
    `recovered = False` and `blackout_ms = None`.
    """
    pre = [t for t in recv_times_mono if t < trigger_mono]
    post = [t for t in recv_times_mono if t >= trigger_mono]

    if not post:
        return {
            "recovered": False,
            "blackout_ms": None,
            "max_gap_ms": _round_opt((end_mono - trigger_mono) * 1000.0, 3),
            "post_trigger_replies": 0,
        }

    # Check the transition from the last pre-trigger reply (or trigger time itself)
    # into the post-trigger stream, plus any gaps within the first 5s post-trigger.
    anchor = pre[-1] if pre else trigger_mono
    timeline = [anchor] + [t for t in post if t <= trigger_mono + max(5.0, (end_mono - trigger_mono))]
    max_gap_s = 0.0
    for i in range(1, len(timeline)):
        gap = timeline[i] - timeline[i - 1]
        if gap > max_gap_s:
            max_gap_s = gap
    blackout_s = max(0.0, max_gap_s - nominal_interval_s)
    return {
        "recovered": True,
        "blackout_ms": _round_opt(blackout_s * 1000.0, 3),
        "max_gap_ms": _round_opt(max_gap_s * 1000.0, 3),
        "post_trigger_replies": len(post),
    }


def measure_nat_rebind(
    host: str,
    tcp_port: int,
    udp_port: int,
    *,
    duration_s: float,
    rebind_delay_s: float,
    rebind_cmd: Optional[str],
    tcp_rate_hz: float = 20.0,
    udp_rate_hz: float = 30.0,
    tcp_bytes: int = 64,
    udp_bytes: int = 1200,
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Run concurrent TCP (20/s) + UDP (30/s) probes while triggering a NAT rebind command."""
    tcp_frame_bytes = max(HEADER_SIZE, tcp_bytes)
    tcp_pad = b"\x5a" * (tcp_frame_bytes - HEADER_SIZE)
    udp_frame_bytes = max(HEADER_SIZE, udp_bytes)
    udp_pad = b"\x6b" * (udp_frame_bytes - HEADER_SIZE)

    start_mono = time.monotonic()
    end_target = start_mono + max(duration_s, rebind_delay_s + 2.0)

    trigger_info: Dict[str, Any] = {
        "trigger_mono": start_mono + rebind_delay_s,
        "cmd": rebind_cmd,
        "returncode": None,
        "stderr": None,
    }

    tcp_samples: List[float] = []
    tcp_recv_mono: List[float] = []
    tcp_sent = 0
    tcp_reconnects = 0

    udp_samples: List[float] = []
    udp_recv_mono: List[float] = []
    udp_sent = 0

    def _run_tcp_rebind() -> None:
        nonlocal tcp_sent, tcp_reconnects
        interval = 1.0 / max(1.0, tcp_rate_hz)
        sock: Optional[socket.socket] = None
        seq = 0

        def _connect() -> Optional[socket.socket]:
            try:
                s = socket.create_connection((host, tcp_port), timeout=1.5)
                try:
                    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                s.settimeout(0.75)
                return s
            except OSError:
                return None

        sock = _connect()
        try:
            while time.monotonic() < end_target:
                next_t = start_mono + seq * interval
                now = time.monotonic()
                if next_t > now:
                    time.sleep(min(next_t - now, 0.25))
                if time.monotonic() >= end_target:
                    break
                if sock is None:
                    sock = _connect()
                    if sock is not None:
                        tcp_reconnects += 1
                    else:
                        tcp_sent += 1
                        seq += 1
                        continue
                send_ns = time.monotonic_ns()
                frame = struct.pack(HEADER_FMT, MAGIC_TCP, seq, tcp_frame_bytes, send_ns) + tcp_pad
                tcp_sent += 1
                seq += 1
                try:
                    sock.sendall(frame)
                    hdr = _recv_exact(sock, HEADER_SIZE)
                    if hdr is None:
                        raise OSError("tcp echo timeout or eof")
                    magic, _rseq, flen, orig_ns = struct.unpack(HEADER_FMT, hdr)
                    if magic != MAGIC_TCP or flen != tcp_frame_bytes:
                        raise OSError("tcp echo framing mismatch")
                    if flen > HEADER_SIZE:
                        rest = _recv_exact(sock, flen - HEADER_SIZE)
                        if rest is None:
                            raise OSError("tcp echo payload eof")
                    now_ns = time.monotonic_ns()
                    tcp_samples.append((now_ns - orig_ns) / 1_000_000.0)
                    tcp_recv_mono.append(time.monotonic())
                except OSError:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def _run_udp_rebind() -> None:
        nonlocal udp_sent
        interval = 1.0 / max(1.0, udp_rate_hz)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.15)
        sock.connect((host, udp_port))
        seen: set[int] = set()
        send_done = threading.Event()

        def _udp_recv() -> None:
            drain_until: Optional[float] = None
            while True:
                if send_done.is_set():
                    if drain_until is None:
                        drain_until = time.monotonic() + 1.0
                    elif time.monotonic() >= drain_until:
                        break
                try:
                    data = sock.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    if send_done.is_set():
                        break
                    continue
                if len(data) < HEADER_SIZE:
                    continue
                magic, rseq, _flen, orig_ns = struct.unpack(HEADER_FMT, data[:HEADER_SIZE])
                if magic != MAGIC_UDP or rseq in seen:
                    continue
                seen.add(rseq)
                now_ns = time.monotonic_ns()
                udp_samples.append((now_ns - orig_ns) / 1_000_000.0)
                udp_recv_mono.append(time.monotonic())

        rt = threading.Thread(target=_udp_recv, name="rebind-udp-recv", daemon=True)
        rt.start()
        seq = 0
        try:
            while time.monotonic() < end_target:
                next_t = start_mono + seq * interval
                now = time.monotonic()
                if next_t > now:
                    time.sleep(min(next_t - now, 0.25))
                if time.monotonic() >= end_target:
                    break
                send_ns = time.monotonic_ns()
                dgram = struct.pack(HEADER_FMT, MAGIC_UDP, seq, udp_frame_bytes, send_ns) + udp_pad
                udp_sent += 1
                seq += 1
                try:
                    sock.send(dgram)
                except OSError:
                    pass
        finally:
            send_done.set()
            rt.join(timeout=2.0)
            try:
                sock.close()
            except OSError:
                pass

    def _run_trigger() -> None:
        wait_s = (start_mono + rebind_delay_s) - time.monotonic()
        if wait_s > 0:
            time.sleep(wait_s)
        trigger_info["trigger_mono"] = time.monotonic()
        if rebind_cmd:
            argv = shlex.split(rebind_cmd)
            proc = subprocess.run(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            trigger_info["returncode"] = proc.returncode
            if proc.stderr.strip():
                trigger_info["stderr"] = proc.stderr.strip()[:500]
        else:
            trigger_info["returncode"] = 0

    t_tcp = threading.Thread(target=_run_tcp_rebind, name="rebind-tcp", daemon=True)
    t_udp = threading.Thread(target=_run_udp_rebind, name="rebind-udp", daemon=True)
    t_trig = threading.Thread(target=_run_trigger, name="rebind-trigger", daemon=True)
    t_tcp.start()
    t_udp.start()
    t_trig.start()
    t_tcp.join()
    t_udp.join()
    t_trig.join()

    actual_end = time.monotonic()
    tcp_summary = summarize_latencies(tcp_samples, sent=tcp_sent)
    tcp_rebind = _compute_rebind_blackout(
        tcp_recv_mono, trigger_info["trigger_mono"], actual_end, 1.0 / max(1.0, tcp_rate_hz)
    )
    tcp_rebind["reconnects"] = tcp_reconnects
    tcp_summary["rebind"] = tcp_rebind

    udp_summary = summarize_latencies(udp_samples, sent=udp_sent)
    udp_rebind = _compute_rebind_blackout(
        udp_recv_mono, trigger_info["trigger_mono"], actual_end, 1.0 / max(1.0, udp_rate_hz)
    )
    udp_summary["rebind"] = udp_rebind

    return tcp_summary, udp_summary, trigger_info


def _open_http_connection(
    target_url: str,
    proxy_url: Optional[str],
    ca_file: Optional[str],
    timeout_s: float = 30.0,
) -> Tuple[http.client.HTTPConnection, str]:
    """Open stdlib HTTP(S) connection (with HTTP CONNECT tunnel when proxied)."""
    parsed = urllib.parse.urlparse(target_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host:
        raise ValueError(f"missing host in --http-url: {target_url!r}")
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")

    ssl_ctx: Optional[ssl.SSLContext] = None
    if scheme == "https":
        ssl_ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()

    if proxy_url:
        p = urllib.parse.urlparse(proxy_url)
        if not p.hostname or not p.port:
            raise ValueError(f"invalid --http-proxy (need host:port): {proxy_url!r}")
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                p.hostname, p.port, context=ssl_ctx, timeout=timeout_s
            )
            conn.set_tunnel(host, port)
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port, timeout=timeout_s)
            conn.set_tunnel(host, port)
    else:
        if scheme == "https":
            conn = http.client.HTTPSConnection(host, port, context=ssl_ctx, timeout=timeout_s)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout_s)

    return conn, base_path


def measure_http_share(
    http_url: str,
    *,
    proxy_url: Optional[str],
    ca_file: Optional[str],
    bulk_mib: float,
    ping_count: int = 30,
) -> Dict[str, Any]:
    """Measure HTTPS/HTTP TTFB/RTT on `/ping` plus bulk download throughput on `/blob`."""
    ttfb_samples_ms: List[float] = []
    sent_pings = max(1, ping_count)
    last_ping_err: Optional[str] = None

    # 1. TTFB/RTT latency pings over keep-alive connection.
    conn, base_path = _open_http_connection(http_url, proxy_url, ca_file, timeout_s=30.0)
    try:
        for _ in range(sent_pings):
            t0 = time.monotonic_ns()
            try:
                conn.request("GET", f"{base_path}/ping", headers={"Connection": "keep-alive"})
                resp = conn.getresponse()
                body = resp.read()
                if resp.status == 200 and len(body) > 0:
                    ttfb_samples_ms.append((time.monotonic_ns() - t0) / 1_000_000.0)
                else:
                    last_ping_err = f"HTTP {resp.status} {resp.reason}"
            except (OSError, http.client.HTTPException) as exc:
                last_ping_err = str(exc)
                try:
                    conn.close()
                except OSError:
                    pass
                conn, base_path = _open_http_connection(http_url, proxy_url, ca_file, timeout_s=30.0)
    finally:
        try:
            conn.close()
        except OSError:
            pass

    # 2. Bulk download throughput (`GET /blob?bytes=<N>`).
    total_bytes = max(1, int(round(bulk_mib * 1024 * 1024)))
    conn2, base_path = _open_http_connection(http_url, proxy_url, ca_file, timeout_s=120.0)
    throughput_mbps: Optional[float] = None
    got_bytes = 0
    error_msg: Optional[str] = None
    try:
        t0 = time.monotonic()
        conn2.request("GET", f"{base_path}/blob?bytes={total_bytes}")
        resp = conn2.getresponse()
        if resp.status != 200:
            error_msg = f"HTTP {resp.status} {resp.reason} on /blob"
        else:
            while True:
                chunk = resp.read(BULK_CHUNK_BYTES)
                if not chunk:
                    break
                got_bytes += len(chunk)
            elapsed = max(1e-9, time.monotonic() - t0)
            if got_bytes == total_bytes:
                throughput_mbps = _round_opt((got_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
            else:
                error_msg = f"short HTTP bulk read: got {got_bytes} of {total_bytes} bytes"
    except (OSError, http.client.HTTPException) as exc:
        error_msg = f"HTTP bulk download failed: {exc}"
    finally:
        try:
            conn2.close()
        except OSError:
            pass

    summary = summarize_latencies(ttfb_samples_ms, sent=sent_pings)
    summary["throughput_mbps"] = throughput_mbps
    summary["bytes_transferred"] = got_bytes
    if error_msg:
        summary["error"] = error_msg
    elif not ttfb_samples_ms and last_ping_err:
        summary["error"] = f"HTTP /ping failed: {last_ping_err}"
    return summary


def _append_jsonl(out_path: Optional[str], records: Iterable[Dict[str, Any]]) -> None:
    lines = [json.dumps(rec, sort_keys=False) for rec in records]
    if out_path:
        path = Path(out_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    for line in lines:
        print(line, flush=True)


def cmd_run(args: argparse.Namespace) -> int:
    """Execute one benchmark workload and append structured JSONL record(s)."""
    base_meta: Dict[str, Any] = {
        "type": "measurement",
        "timestamp_utc": utc_now_iso(),
        "system": args.system,
        "transport": args.transport or args.system,
        "profile": args.profile,
        "duration_s": args.duration,
        "mtu": args.mtu,
        "rtt_ms": args.rtt_ms,
        "loss_pct": args.loss_pct,
        "saturated": bool(args.saturated),
        "bulk_mib": args.bulk_mib,
    }

    bulk_host = args.bulk_host or args.host
    bulk_bytes = max(1, int(round(args.bulk_mib * 1024 * 1024)))
    sampler = ProcessResourceSampler(args.monitor_pid or [])

    records: List[Dict[str, Any]] = []
    workload = args.workload

    if workload == "bulk":
        sampler.start()
        got, elapsed = _run_bulk_transfer_once(bulk_host, args.bulk_port, bulk_bytes, timeout_s=120.0)
        cpu_pct, peak_rss = sampler.stop()
        mbps = _round_opt((got * 8.0) / (elapsed * 1_000_000.0), 3) if got > 0 else None
        rec = dict(base_meta)
        rec.update(
            {
                "workload": "bulk_tcp",
                "min_ms": None,
                "p50_ms": None,
                "p95_ms": None,
                "p99_ms": None,
                "max_ms": None,
                "mean_ms": None,
                "jitter_ms": None,
                "stutters_gt_150ms": 0,
                "stutters_gt_150ms_pct": None,
                "sent": bulk_bytes,
                "received": got,
                "delivery_pct": _round_opt(100.0 * got / bulk_bytes, 2),
                "throughput_mbps": mbps,
                "elapsed_s": _round_opt(elapsed, 3),
                "cpu_pct": cpu_pct,
                "peak_rss_kib": peak_rss,
            }
        )
        records.append(rec)

    elif workload in ("tcp", "udp", "game"):
        sat_stop = threading.Event()
        sat_workers: List[threading.Thread] = []
        sat_stats: Dict[str, Any] = {}

        sampler.start()
        if args.saturated:
            if not args.bulk_port:
                raise SystemExit("--saturated requires --bulk-port")
            sat_workers, sat_stats = _start_saturation_workers(
                bulk_host=bulk_host,
                bulk_port=args.bulk_port,
                bulk_bytes=bulk_bytes,
                concurrency=args.saturation_streams,
                stop_event=sat_stop,
            )
            # Let saturation bulk TCP ramp briefly before measuring latency.
            time.sleep(min(0.5, args.duration * 0.1))

        tcp_res: Optional[Dict[str, Any]] = None
        udp_res: Optional[Dict[str, Any]] = None
        if workload == "game":
            # Run TCP ticks (20/s) and UDP datagrams (30/s) concurrently, matching
            # real game traffic (Minecraft TCP + Valheim/Bedrock UDP).
            holder: Dict[str, Dict[str, Any]] = {}

            def _do_tcp() -> None:
                holder["tcp"] = measure_tcp_ticks(
                    args.host,
                    args.tcp_port,
                    duration_s=args.duration,
                    rate_hz=args.tcp_rate,
                    payload_bytes=args.tcp_bytes,
                )

            def _do_udp() -> None:
                holder["udp"] = measure_udp_datagrams(
                    args.host,
                    args.udp_port,
                    duration_s=args.duration,
                    rate_hz=args.udp_rate,
                    payload_bytes=args.udp_bytes,
                )

            t1 = threading.Thread(target=_do_tcp, daemon=True)
            t2 = threading.Thread(target=_do_udp, daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            tcp_res = holder.get("tcp")
            udp_res = holder.get("udp")
        elif workload == "tcp":
            tcp_res = measure_tcp_ticks(
                args.host,
                args.tcp_port,
                duration_s=args.duration,
                rate_hz=args.tcp_rate,
                payload_bytes=args.tcp_bytes,
            )
        elif workload == "udp":
            udp_res = measure_udp_datagrams(
                args.host,
                args.udp_port,
                duration_s=args.duration,
                rate_hz=args.udp_rate,
                payload_bytes=args.udp_bytes,
            )

        sat_mbps = (
            _stop_saturation_workers(sat_stop, sat_workers, sat_stats)
            if args.saturated
            else None
        )
        cpu_pct, peak_rss = sampler.stop()

        if tcp_res is not None:
            rec = dict(base_meta)
            rec.update(tcp_res)
            rec.update(
                {
                    "workload": "tcp_ticks",
                    "throughput_mbps": sat_mbps,
                    "cpu_pct": cpu_pct,
                    "peak_rss_kib": peak_rss,
                }
            )
            records.append(rec)

        if udp_res is not None:
            rec = dict(base_meta)
            rec.update(udp_res)
            rec.update(
                {
                    "workload": "udp_datagrams",
                    "udp_payload_bytes": args.udp_bytes,
                    "throughput_mbps": sat_mbps,
                    "cpu_pct": cpu_pct,
                    "peak_rss_kib": peak_rss,
                }
            )
            records.append(rec)

    elif workload == "nat-rebind":
        sampler.start()
        tcp_res, udp_res, trig_info = measure_nat_rebind(
            args.host,
            args.tcp_port,
            args.udp_port,
            duration_s=args.duration,
            rebind_delay_s=args.rebind_delay,
            rebind_cmd=args.rebind_cmd,
            tcp_rate_hz=args.tcp_rate,
            udp_rate_hz=args.udp_rate,
            tcp_bytes=args.tcp_bytes,
            udp_bytes=args.udp_bytes,
        )
        cpu_pct, peak_rss = sampler.stop()

        for wl_name, res in (("tcp_ticks", tcp_res), ("udp_datagrams", udp_res)):
            rec = dict(base_meta)
            rec.update(res)
            rec.update(
                {
                    "workload": wl_name,
                    "throughput_mbps": None,
                    "cpu_pct": cpu_pct,
                    "peak_rss_kib": peak_rss,
                    "rebind_returncode": trig_info.get("returncode"),
                }
            )
            records.append(rec)

    elif workload == "http":
        if not args.http_url:
            raise SystemExit("--workload http requires --http-url")
        sampler.start()
        http_res = measure_http_share(
            args.http_url,
            proxy_url=args.http_proxy,
            ca_file=args.ca_file,
            bulk_mib=args.bulk_mib,
            ping_count=args.http_pings,
        )
        cpu_pct, peak_rss = sampler.stop()
        rec = dict(base_meta)
        rec.update(http_res)
        rec.update(
            {
                "workload": "http_share",
                "cpu_pct": cpu_pct,
                "peak_rss_kib": peak_rss,
            }
        )
        records.append(rec)

    else:
        raise SystemExit(f"unknown workload: {workload}")

    _append_jsonl(args.out, records)
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    """Wait deterministically until TCP (host, port) accepts a connection."""
    deadline = time.monotonic() + args.timeout
    last_err: Optional[str] = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((args.host, args.port), timeout=1.0):
                return 0
        except OSError as exc:
            last_err = str(exc)
            time.sleep(0.1)
    print(
        f"probe failed: {args.host}:{args.port} unreachable after {args.timeout}s ({last_err})",
        file=sys.stderr,
    )
    return 1


def cmd_safety_check(args: argparse.Namespace) -> int:
    """Fail closed if any supplied registry/relay/apex URL targets production."""
    errors: List[str] = []
    checked: List[str] = []

    for url in args.registry_url or []:
        checked.append(url)
        err = check_url_safety(url, label="registry-url")
        if err:
            errors.append(err)

    for url in args.relay_url or []:
        checked.append(url)
        err = check_url_safety(url, label="relay-url")
        if err:
            errors.append(err)

    for url in args.url or []:
        checked.append(url)
        err = check_url_safety(url, label="url")
        if err:
            errors.append(err)

    if args.apex:
        checked.append(args.apex)
        err = check_hostname_safety(args.apex, label="apex")
        if err:
            errors.append(err)

    if errors:
        for e in errors:
            print(f"SAFETY CHECK FAILED: {e}", file=sys.stderr)
        return 2

    if not args.quiet:
        print(
            json.dumps(
                {"status": "ok", "checked_count": len(checked)},
                sort_keys=True,
            )
        )
    return 0


def _run_cmd_first_line(argv: Sequence[str], cwd: Optional[str] = None) -> Optional[str]:
    try:
        proc = subprocess.run(
            list(argv),
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=5.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or "").strip()
    if not out:
        return None
    return out.splitlines()[0].strip()


def _detect_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        try:
            for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.lower().startswith("model name") and ":" in line:
                    return line.split(":", 1)[1].strip()
                if line.lower().startswith("hardware") and ":" in line:
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    mac_brand = _run_cmd_first_line(["sysctl", "-n", "machdep.cpu.brand_string"])
    if mac_brand:
        return mac_brand
    return platform.processor() or platform.machine() or "unknown"


def _detect_ram_mib() -> Optional[int]:
    meminfo = Path("/proc/meminfo")
    if meminfo.is_file():
        try:
            for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) // 1024
        except (OSError, ValueError):
            pass
    mac_mem = _run_cmd_first_line(["sysctl", "-n", "hw.memsize"])
    if mac_mem and mac_mem.isdigit():
        return int(mac_mem) // (1024 * 1024)
    return None


def _sha256_file(path: Path) -> Optional[str]:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def collect_metadata(args: argparse.Namespace) -> Dict[str, Any]:
    repo_dir = args.repo_dir or str(Path(__file__).resolve().parent.parent)
    git_commit = _run_cmd_first_line(["git", "-C", repo_dir, "rev-parse", "HEAD"])
    git_status = _run_cmd_first_line(["git", "-C", repo_dir, "status", "--porcelain"])
    git_dirty = bool(git_status)

    hogman_sha256: Optional[str] = None
    hogman_version: Optional[str] = None
    hogman_bin_name: Optional[str] = None
    if args.hogman_bin:
        bin_path = Path(args.hogman_bin)
        hogman_bin_name = bin_path.name
        hogman_sha256 = _sha256_file(bin_path)
        hogman_version = _run_cmd_first_line([str(bin_path), "--version"])

    uname_info = platform.uname()
    uname_str = f"{uname_info.system} {uname_info.release} {uname_info.version} {uname_info.machine}"

    tool_versions = {
        "wireguard_go": _run_cmd_first_line(["wireguard-go", "--version"]),
        "wg": _run_cmd_first_line(["wg", "--version"]),
        "tc": _run_cmd_first_line(["tc", "-V"]),
        "conntrack": _run_cmd_first_line(["conntrack", "--version"]),
        "iptables": _run_cmd_first_line(["iptables", "--version"]),
        "openssl": _run_cmd_first_line(["openssl", "version"]),
        "python": sys.version.split()[0],
    }

    return {
        "type": "run_metadata",
        "timestamp_utc": utc_now_iso(),
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "hogman_bin_name": hogman_bin_name,
        "hogman_bin_sha256": hogman_sha256,
        "hogman_version": hogman_version,
        "uname": uname_str,
        "kernel": uname_info.release,
        "os": platform.platform(),
        "machine": uname_info.machine,
        "cpu_model": _detect_cpu_model(),
        "cpu_count": os.cpu_count(),
        "ram_mib": _detect_ram_mib(),
        "tool_versions": tool_versions,
        "reproduce_cmd": args.reproduce_cmd,
        "profiles": args.profiles.split(",") if args.profiles else None,
        "systems": args.systems.split(",") if args.systems else None,
        "duration_s": args.duration,
        "bulk_mib": args.bulk_mib,
        "mtu": args.mtu,
    }


def cmd_metadata(args: argparse.Namespace) -> int:
    rec = collect_metadata(args)
    _append_jsonl(args.out, [rec])
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="workload.py",
        description="Pure-stdlib workload generator, metrics collector, and safety checker for Hogman netns benchmarks.",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    # server
    p_srv = sub.add_parser("server", help="Run benchmark TCP/UDP/Bulk/HTTP responder servers.")
    p_srv.add_argument("--bind", default="0.0.0.0", help="IP address to bind (default: 0.0.0.0).")
    p_srv.add_argument("--tcp-port", type=int, default=19001, help="TCP tick echo port (0=ephemeral).")
    p_srv.add_argument("--udp-port", type=int, default=19001, help="UDP datagram echo port (0=ephemeral).")
    p_srv.add_argument("--bulk-port", type=int, default=19002, help="Bulk TCP source/sink port (0=ephemeral).")
    p_srv.add_argument(
        "--http-port",
        type=int,
        default=19003,
        help="Local HTTP/1.1 responder port (0=ephemeral, -1=disable).",
    )
    p_srv.add_argument("--ready-file", help="Atomically write bound ports JSON when all listeners are ready.")
    p_srv.set_defaults(func=cmd_server)

    # run
    p_run = sub.add_parser("run", help="Run a deterministic workload measurement and append JSONL.")
    p_run.add_argument(
        "--workload",
        required=True,
        choices=["game", "tcp", "udp", "bulk", "nat-rebind", "http"],
        help="Workload type to execute.",
    )
    p_run.add_argument("--system", required=True, help="System name (e.g. direct, kernel-wg, wireguard-go, hogman-game).")
    p_run.add_argument("--transport", help="Transport label (defaults to --system).")
    p_run.add_argument("--profile", required=True, help="Network profile name (e.g. clean_20ms_quiet).")
    p_run.add_argument("--host", default="127.0.0.1", help="Target host IP/hostname for TCP/UDP probes.")
    p_run.add_argument("--tcp-port", type=int, default=19001, help="Target TCP tick echo port.")
    p_run.add_argument("--udp-port", type=int, default=19001, help="Target UDP datagram echo port.")
    p_run.add_argument("--bulk-host", help="Optional separate host for bulk/saturation TCP transfers.")
    p_run.add_argument("--bulk-port", type=int, default=19002, help="Target bulk TCP port.")
    p_run.add_argument("--http-url", help="Target base HTTP(S) URL for --workload http.")
    p_run.add_argument("--http-proxy", help="HTTP CONNECT proxy URL (e.g. http://127.0.0.1:<port>).")
    p_run.add_argument("--ca-file", help="PEM CA file for TLS verification in --workload http.")
    p_run.add_argument("--http-pings", type=int, default=30, help="Number of /ping TTFB probes for --workload http.")
    p_run.add_argument("--duration", type=float, default=15.0, help="Probe duration in seconds (default: 15).")
    p_run.add_argument("--tcp-rate", type=float, default=20.0, help="TCP tick rate Hz (default: 20).")
    p_run.add_argument("--udp-rate", type=float, default=30.0, help="UDP datagram rate Hz (default: 30).")
    p_run.add_argument("--tcp-bytes", type=int, default=64, help="TCP tick payload bytes (default: 64).")
    p_run.add_argument("--udp-bytes", type=int, default=1200, help="UDP datagram payload bytes (default: 1200).")
    p_run.add_argument("--bulk-mib", type=float, default=50.0, help="Bulk transfer size in MiB (default: 50).")
    p_run.add_argument("--saturated", action="store_true", help="Run concurrent bulk downloads while probing latency.")
    p_run.add_argument("--saturation-streams", type=int, default=1, help="Concurrent bulk workers in --saturated mode.")
    p_run.add_argument("--rebind-delay", type=float, default=3.0, help="Seconds before firing --rebind-cmd.")
    p_run.add_argument("--rebind-cmd", help="Command executed mid-run for --workload nat-rebind (shell=False).")
    p_run.add_argument("--mtu", type=int, default=1500, help="Simulated WAN MTU metadata (default: 1500).")
    p_run.add_argument("--rtt-ms", type=float, default=0.0, help="Simulated WAN RTT metadata in ms.")
    p_run.add_argument("--loss-pct", type=float, default=0.0, help="Simulated WAN RT loss %% metadata.")
    p_run.add_argument(
        "--monitor-pid",
        type=int,
        action="append",
        help="Repeatable PID to sample Linux /proc CPU %% and peak RSS KiB.",
    )
    p_run.add_argument("--out", help="JSONL file to append measurement records to.")
    p_run.set_defaults(func=cmd_run)

    # probe
    p_probe = sub.add_parser("probe", help="Wait deterministically for a TCP endpoint to accept connections.")
    p_probe.add_argument("--host", required=True)
    p_probe.add_argument("--port", type=int, required=True)
    p_probe.add_argument("--timeout", type=float, default=15.0)
    p_probe.set_defaults(func=cmd_probe)

    # safety-check
    p_safe = sub.add_parser("safety-check", help="Fail closed if any URL/apex targets production.")
    p_safe.add_argument("--registry-url", action="append", help="Registry URL to validate (repeatable).")
    p_safe.add_argument("--relay-url", action="append", help="Relay URL to validate (repeatable).")
    p_safe.add_argument("--url", action="append", help="Generic URL to validate (repeatable).")
    p_safe.add_argument("--apex", help="Pen apex hostname to validate.")
    p_safe.add_argument("--quiet", action="store_true", help="Suppress stdout on success.")
    p_safe.set_defaults(func=cmd_safety_check)

    # metadata
    p_meta = sub.add_parser("metadata", help="Emit a run_metadata provenance JSONL record.")
    p_meta.add_argument("--hogman-bin", help="Path to the shipped hogman binary.")
    p_meta.add_argument("--repo-dir", help="Repository directory for git commit detection.")
    p_meta.add_argument("--reproduce-cmd", help="Exact command string to reproduce the run.")
    p_meta.add_argument("--profiles", help="Comma-separated profile list.")
    p_meta.add_argument("--systems", help="Comma-separated system list.")
    p_meta.add_argument("--duration", type=float, help="Probe duration seconds.")
    p_meta.add_argument("--bulk-mib", type=float, help="Bulk size MiB.")
    p_meta.add_argument("--mtu", type=int, help="WAN MTU bytes.")
    p_meta.add_argument("--out", help="JSONL file to append metadata record to.")
    p_meta.set_defaults(func=cmd_metadata)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
