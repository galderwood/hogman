#!/usr/bin/env python3
"""Pure-Python unit and loopback integration tests for `bench/`.

Runs cleanly on macOS and Linux without root privileges and with zero external
Python packages (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

BENCH_DIR = Path(__file__).resolve().parent.parent
WORKLOAD_PY = BENCH_DIR / "workload.py"
REPORT_PY = BENCH_DIR / "report.py"
RUN_BENCH_SH = BENCH_DIR / "run-bench.sh"

sys.path.insert(0, str(BENCH_DIR))
import report  # noqa: E402
import workload  # noqa: E402


# ---------------------------------------------------------------------------
# Helpers for local CONNECT proxy + TLS loopback testing (hogman-web path)
# ---------------------------------------------------------------------------


def _generate_ephemeral_tls_pki(tmp_dir: Path) -> Dict[str, Path]:
    """Generate a runtime ephemeral CA + localhost SAN leaf cert via openssl."""
    ca_key = tmp_dir / "ca.key"
    ca_crt = tmp_dir / "ca.crt"
    leaf_key = tmp_dir / "leaf.key"
    leaf_csr = tmp_dir / "leaf.csr"
    leaf_crt = tmp_dir / "leaf.crt"
    leaf_ext = tmp_dir / "leaf.ext"

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_crt),
            "-days",
            "2",
            "-subj",
            "/CN=Bench Test Ephemeral CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    leaf_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )

    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(leaf_csr),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(leaf_crt),
            "-days",
            "2",
            "-extfile",
            str(leaf_ext),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    return {
        "ca_crt": ca_crt,
        "leaf_crt": leaf_crt,
        "leaf_key": leaf_key,
    }


class _ConnectProxyHandler(socketserver.StreamRequestHandler):
    """Minimal loopback HTTP CONNECT blind tunnel proxy for testing hogman-web."""

    def handle(self) -> None:
        line = self.rfile.readline(4096)
        if not line:
            return
        parts = line.decode("ascii", errors="replace").strip().split()
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            self.wfile.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        target = parts[1]
        # Consume remaining request headers.
        while True:
            hdr = self.rfile.readline(4096)
            if not hdr or hdr in (b"\r\n", b"\n"):
                break
        host, port_s = target.rsplit(":", 1)
        port = int(port_s)
        try:
            upstream = socket.create_connection((host, port), timeout=5.0)
        except OSError:
            self.wfile.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()

        client_sock = self.connection
        sockets = [client_sock, upstream]
        try:
            while True:
                rlist, _, _ = select.select(sockets, [], [], 5.0)
                if not rlist:
                    continue
                for s in rlist:
                    data = s.recv(65536)
                    if not data:
                        return
                    dst = upstream if s is client_sock else client_sock
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _PausableTcpRelay:
    """Loopback TCP relay that drops active connections while a marker file exists."""

    def __init__(self, target_host: str, target_port: int, blackout_marker: Path) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.blackout_marker = blackout_marker
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if self.blackout_marker.exists():
                client.close()
                continue
            threading.Thread(target=self._bridge, args=(client,), daemon=True).start()

    def _bridge(self, client: socket.socket) -> None:
        try:
            upstream = socket.create_connection((self.target_host, self.target_port), timeout=2.0)
        except OSError:
            client.close()
            return
        client.settimeout(0.05)
        upstream.settimeout(0.05)
        try:
            while not self._stop.is_set():
                if self.blackout_marker.exists():
                    break
                rlist, _, _ = select.select([client, upstream], [], [], 0.05)
                for s in rlist:
                    data = s.recv(65536)
                    if not data:
                        return
                    dst = upstream if s is client else client
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
            try:
                upstream.close()
            except OSError:
                pass

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


class _PausableUdpRelay:
    """Loopback UDP relay that drops datagrams while a marker file exists."""

    def __init__(self, target_host: str, target_port: int, blackout_marker: Path) -> None:
        self.target = (target_host, target_port)
        self.blackout_marker = blackout_marker
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self._up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._up.settimeout(0.05)
        self._last_client: Optional[Any] = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                rlist, _, _ = select.select([self._sock, self._up], [], [], 0.05)
            except (OSError, ValueError):
                break
            for s in rlist:
                try:
                    data, addr = s.recvfrom(65535)
                except OSError:
                    continue
                if self.blackout_marker.exists():
                    continue
                if s is self._sock:
                    self._last_client = addr
                    try:
                        self._up.sendto(data, self.target)
                    except OSError:
                        pass
                elif self._last_client is not None:
                    try:
                        self._sock.sendto(data, self._last_client)
                    except OSError:
                        pass

    def close(self) -> None:
        self._stop.set()
        for s in (self._sock, self._up):
            try:
                s.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Unit & Integration Tests
# ---------------------------------------------------------------------------


class TestSafetyCheck(unittest.TestCase):
    def test_rejects_production_urls_and_uppercase_variants(self) -> None:
        forbidden = [
            "https://registry.hogman.network",
            "https://relay.hogpen.network",
            "https://hogman-1.example",
            "https://derp1.example",
            "HTTPS://REGISTRY.HOGMAN.NETWORK",
            "https://RELAY.HOGPEN.NETWORK/ping",
            "https://HOGMAN-1.internal:8443",
            "https://DERP1.Example:443",
            "https://hogman.network",
            "https://sub.a.hogpen.network",
            "ftp://registry.bench.internal",
            "",
        ]
        for url in forbidden:
            with self.subTest(url=url):
                err = workload.check_url_safety(url, label="registry-url")
                self.assertIsNotNone(err, f"expected rejection for {url!r}")

    def test_accepts_bench_and_non_prod_urls(self) -> None:
        allowed = [
            "https://registry.bench.internal:8443",
            "https://relay.bench.internal:8443",
            "https://registry.dev.hogman-test.jp.net",
            "https://relay.dev.hogman-test.jp.net",
            "http://127.0.0.1:18080",
        ]
        for url in allowed:
            with self.subTest(url=url):
                err = workload.check_url_safety(url, label="registry-url")
                self.assertIsNone(err, f"expected acceptance for {url!r}, got {err}")

    def test_safety_check_cli_exit_codes(self) -> None:
        ok = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "safety-check",
                "--registry-url",
                "https://registry.bench.internal:8443",
                "--relay-url",
                "https://registry.dev.hogman-test.jp.net",
                "--apex",
                "p.bench.internal",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)

        bad = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "safety-check",
                "--registry-url",
                "https://registry.hogman.network",
                "--relay-url",
                "https://relay.bench.internal:8443",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("SAFETY CHECK FAILED", bad.stderr)

        bad_apex = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "safety-check",
                "--apex",
                "p.hogpen.network",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_apex.returncode, 0)

    def test_rejects_public_and_cgnat_ip_literals_and_allows_local_private_testnet(self) -> None:
        # Construct RFC 6598 CGNAT addresses dynamically without embedding literal
        # CGNAT dotted-quad strings in source files.
        cgnat_first = str(ipaddress.IPv4Address((100 << 24) | (64 << 16) | 1))
        cgnat_mid = str(ipaddress.IPv4Address((100 << 24) | (100 << 16) | (1 << 8) | 1))
        cgnat_last = str(ipaddress.IPv4Address((100 << 24) | (127 << 16) | (255 << 8) | 254))

        rejected_hosts = [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "[2606:4700::1]",
            "2606:4700::1",
            "[2001:4860:4860::8888]",
            "::",
            "fe80::1",
            "[::ffff:1.1.1.1]",
            cgnat_first,
            cgnat_mid,
            cgnat_last,
            f"[::ffff:{cgnat_first}]",
        ]
        for host in rejected_hosts:
            with self.subTest(host=host):
                err = workload.check_hostname_safety(host, label="apex")
                self.assertIsNotNone(err, f"expected IP literal rejection for {host!r}")

        rejected_urls = [
            "https://1.1.1.1:8443",
            "https://8.8.8.8/ping",
            "https://[2606:4700::1]:8443",
            "http://[2001:4860:4860::8888]:8080",
            f"https://{cgnat_first}:8443",
            f"https://{cgnat_mid}:8443",
        ]
        for url in rejected_urls:
            with self.subTest(url=url):
                err = workload.check_url_safety(url, label="registry-url")
                self.assertIsNotNone(err, f"expected URL IP literal rejection for {url!r}")

        allowed_hosts = [
            "10.200.1.1",
            "127.0.0.1",
            "127.0.1.1",
            "[::1]",
            "::1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.10",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
        ]
        for host in allowed_hosts:
            with self.subTest(allowed_host=host):
                err = workload.check_hostname_safety(host, label="apex")
                self.assertIsNone(err, f"expected acceptance for {host!r}, got {err}")

        allowed_urls = [
            "https://10.200.1.1:8443",
            "http://127.0.0.1:18080",
            "http://[::1]:18080",
            "https://192.0.2.10:8443",
            "https://198.51.100.10:8443",
            "https://203.0.113.10:8443",
        ]
        for url in allowed_urls:
            with self.subTest(allowed_url=url):
                err = workload.check_url_safety(url, label="registry-url")
                self.assertIsNone(err, f"expected acceptance for {url!r}, got {err}")

        # Verify CLI exit codes end-to-end for public IPv4, public IPv6, CGNAT, and allowed locals.
        for bad_args in (
            ["--registry-url", "https://1.1.1.1:8443"],
            ["--relay-url", "https://8.8.8.8:8443"],
            ["--registry-url", "https://[2606:4700::1]:8443"],
            ["--apex", "[2606:4700::1]"],
            ["--registry-url", f"https://{cgnat_first}:8443"],
        ):
            with self.subTest(cli_reject=bad_args):
                proc = subprocess.run(
                    [sys.executable, str(WORKLOAD_PY), "safety-check", *bad_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected CLI failure for {bad_args}")
                self.assertIn("SAFETY CHECK FAILED", proc.stderr)

        for ok_args in (
            ["--registry-url", "https://10.200.1.1:8443", "--relay-url", "http://127.0.0.1:18080", "--apex", "[::1]"],
            ["--registry-url", "http://[::1]:18080", "--apex", "10.200.1.1"],
        ):
            with self.subTest(cli_allow=ok_args):
                proc = subprocess.run(
                    [sys.executable, str(WORKLOAD_PY), "safety-check", *ok_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)


class TestMetricsMath(unittest.TestCase):
    def test_percentiles_jitter_stutters_and_delivery(self) -> None:
        samples = [10.0, 20.0, 30.0, 40.0, 160.0]
        res = workload.summarize_latencies(samples, sent=6)
        self.assertEqual(res["min_ms"], 10.0)
        self.assertEqual(res["p50_ms"], 30.0)
        self.assertEqual(res["max_ms"], 160.0)
        self.assertGreaterEqual(res["p95_ms"], res["p50_ms"])
        self.assertGreaterEqual(res["p99_ms"], res["p95_ms"])
        self.assertEqual(res["mean_ms"], 52.0)
        # Consecutive diffs: |20-10|=10, |30-20|=10, |40-30|=10, |160-40|=120 -> avg=37.5
        self.assertEqual(res["jitter_ms"], 37.5)
        self.assertEqual(res["stutters_gt_150ms"], 1)
        self.assertEqual(res["stutters_gt_150ms_pct"], 20.0)
        self.assertEqual(res["sent"], 6)
        self.assertEqual(res["received"], 5)
        self.assertAlmostEqual(res["delivery_pct"], 83.33, places=2)

    def test_empty_samples(self) -> None:
        res = workload.summarize_latencies([], sent=10)
        self.assertIsNone(res["p50_ms"])
        self.assertIsNone(res["jitter_ms"])
        self.assertEqual(res["delivery_pct"], 0.0)
        self.assertEqual(res["received"], 0)


class TestLoopbackWorkloads(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="hogman-bench-test-")
        self.tmp_dir = Path(self._tmp.name)
        self.ready_file = self.tmp_dir / "server.ready"
        self.server_proc = subprocess.Popen(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "server",
                "--bind",
                "127.0.0.1",
                "--tcp-port",
                "0",
                "--udp-port",
                "0",
                "--bulk-port",
                "0",
                "--http-port",
                "0",
                "--ready-file",
                str(self.ready_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 10.0
        while not self.ready_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.ready_file.exists(), "workload.py server did not write ready file")
        self.ports = json.loads(self.ready_file.read_text(encoding="utf-8"))

    def tearDown(self) -> None:
        self.server_proc.terminate()
        try:
            self.server_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.server_proc.kill()
            self.server_proc.wait(timeout=2)
        if self.server_proc.stdout:
            self.server_proc.stdout.close()
        if self.server_proc.stderr:
            self.server_proc.stderr.close()
        self._tmp.cleanup()

    def test_quiet_game_and_bulk_and_saturated_loopback(self) -> None:
        out_jsonl = self.tmp_dir / "results.jsonl"

        # 1. Quiet TCP ticks (20/s) + UDP datagrams (30/s, 1200 B)
        proc = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "run",
                "--workload",
                "game",
                "--system",
                "direct",
                "--profile",
                "clean_20ms_quiet",
                "--host",
                "127.0.0.1",
                "--tcp-port",
                str(self.ports["tcp_port"]),
                "--udp-port",
                str(self.ports["udp_port"]),
                "--udp-bytes",
                "1200",
                "--duration",
                "1.2",
                "--monitor-pid",
                str(self.server_proc.pid),
                "--out",
                str(out_jsonl),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

        # 2. Standalone 2 MiB bulk TCP throughput
        proc_bulk = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "run",
                "--workload",
                "bulk",
                "--system",
                "direct",
                "--profile",
                "clean_20ms_quiet",
                "--host",
                "127.0.0.1",
                "--bulk-port",
                str(self.ports["bulk_port"]),
                "--bulk-mib",
                "2",
                "--duration",
                "1.0",
                "--out",
                str(out_jsonl),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_bulk.returncode, 0, proc_bulk.stderr)

        # 3. Saturated mode: concurrent 2 MiB bulk + TCP ticks + UDP datagrams
        proc_sat = subprocess.run(
            [
                sys.executable,
                str(WORKLOAD_PY),
                "run",
                "--workload",
                "game",
                "--system",
                "direct",
                "--profile",
                "clean_20ms_saturated",
                "--host",
                "127.0.0.1",
                "--tcp-port",
                str(self.ports["tcp_port"]),
                "--udp-port",
                str(self.ports["udp_port"]),
                "--bulk-port",
                str(self.ports["bulk_port"]),
                "--bulk-mib",
                "2",
                "--saturated",
                "--udp-bytes",
                "1200",
                "--duration",
                "1.2",
                "--out",
                str(out_jsonl),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_sat.returncode, 0, proc_sat.stderr)

        lines = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)

        tcp_quiet, udp_quiet, bulk_quiet, tcp_sat, udp_sat = lines
        for rec in (tcp_quiet, udp_quiet, tcp_sat, udp_sat):
            for key in (
                "min_ms",
                "p50_ms",
                "p95_ms",
                "p99_ms",
                "max_ms",
                "mean_ms",
                "jitter_ms",
                "stutters_gt_150ms",
                "delivery_pct",
            ):
                self.assertIn(key, rec)
                self.assertIsNotNone(rec[key], f"missing {key} in {rec}")
            self.assertGreaterEqual(rec["delivery_pct"], 80.0)
            self.assertGreaterEqual(rec["p99_ms"], rec["p50_ms"])
            self.assertGreaterEqual(rec["max_ms"], rec["p99_ms"])

        self.assertEqual(bulk_quiet["workload"], "bulk_tcp")
        self.assertEqual(bulk_quiet["delivery_pct"], 100.0)
        self.assertGreater(bulk_quiet["throughput_mbps"], 1.0)

        self.assertTrue(tcp_sat["saturated"])
        self.assertTrue(udp_sat["saturated"])
        self.assertGreater(tcp_sat["throughput_mbps"], 1.0)

    def test_https_connect_proxy_workload_path(self) -> None:
        if shutil.which("openssl") is None:
            self.skipTest("openssl not installed")
        pki = _generate_ephemeral_tls_pki(self.tmp_dir)

        # Start TLS HTTPS responder using workload._BenchHttpHandler.
        tls_srv = workload._ReusableHTTPServer(("127.0.0.1", 0), workload._BenchHttpHandler)
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(pki["leaf_crt"]), keyfile=str(pki["leaf_key"]))
        tls_srv.socket = tls_ctx.wrap_socket(tls_srv.socket, server_side=True)
        tls_port = tls_srv.server_address[1]
        t_tls = threading.Thread(target=tls_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t_tls.start()

        # Start local HTTP CONNECT blind tunnel proxy.
        proxy_srv = _ThreadingTCPServer(("127.0.0.1", 0), _ConnectProxyHandler)
        proxy_port = proxy_srv.server_address[1]
        t_proxy = threading.Thread(target=proxy_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t_proxy.start()

        out_jsonl = self.tmp_dir / "http.jsonl"
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(WORKLOAD_PY),
                    "run",
                    "--workload",
                    "http",
                    "--system",
                    "hogman-web",
                    "--transport",
                    "alpn-web",
                    "--profile",
                    "clean_20ms_quiet",
                    "--http-url",
                    f"https://127.0.0.1:{tls_port}",
                    "--http-proxy",
                    f"http://127.0.0.1:{proxy_port}",
                    "--ca-file",
                    str(pki["ca_crt"]),
                    "--http-pings",
                    "10",
                    "--bulk-mib",
                    "2",
                    "--out",
                    str(out_jsonl),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            proxy_srv.shutdown()
            proxy_srv.server_close()
            tls_srv.shutdown()
            tls_srv.server_close()

        records = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(records), 1)
        rec = records[0]
        self.assertEqual(rec["workload"], "http_share")
        self.assertEqual(rec["system"], "hogman-web")
        self.assertEqual(rec["received"], 10)
        self.assertEqual(rec["bytes_transferred"], 2 * 1024 * 1024)
        self.assertIsNotNone(rec["p50_ms"])
        self.assertIsNotNone(rec["p99_ms"])
        self.assertGreater(rec["throughput_mbps"], 1.0)

    def test_conntrack_rebind_callback_and_blackout_measurement(self) -> None:
        marker = self.tmp_dir / "blackout.flag"
        tcp_relay = _PausableTcpRelay("127.0.0.1", self.ports["tcp_port"], marker)
        udp_relay = _PausableUdpRelay("127.0.0.1", self.ports["udp_port"], marker)
        tcp_relay.start()
        udp_relay.start()

        # Callback script simulates a ~250 ms NAT flush outage before recovery.
        trigger_script = self.tmp_dir / "trigger_blackout.py"
        trigger_script.write_text(
            "import pathlib, sys, time\n"
            "p = pathlib.Path(sys.argv[1])\n"
            "p.write_text('1')\n"
            "time.sleep(0.25)\n"
            "p.unlink(missing_ok=True)\n",
            encoding="utf-8",
        )

        out_jsonl = self.tmp_dir / "rebind.jsonl"
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(WORKLOAD_PY),
                    "run",
                    "--workload",
                    "nat-rebind",
                    "--system",
                    "hogman-game",
                    "--profile",
                    "nat_rebind_conntrack",
                    "--host",
                    "127.0.0.1",
                    "--tcp-port",
                    str(tcp_relay.port),
                    "--udp-port",
                    str(udp_relay.port),
                    "--duration",
                    "2.0",
                    "--rebind-delay",
                    "0.5",
                    "--rebind-cmd",
                    f"{sys.executable} {trigger_script} {marker}",
                    "--out",
                    str(out_jsonl),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
        finally:
            tcp_relay.close()
            udp_relay.close()

        records = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(records), 2)
        for rec in records:
            self.assertEqual(rec["rebind_returncode"], 0)
            rb = rec["rebind"]
            self.assertTrue(rb["recovered"], f"expected recovery in {rec}")
            self.assertIsNotNone(rb["blackout_ms"])
            self.assertGreaterEqual(rb["blackout_ms"], 100.0)


class TestMetadataAndReport(unittest.TestCase):
    def test_metadata_record_generation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hogman-meta-test-") as td:
            td_path = Path(td)
            fake_bin = td_path / "hogman-fake"
            fake_bin.write_text("#!/bin/sh\necho 'hogman 2.0.0-bench'\n", encoding="utf-8")
            os.chmod(fake_bin, 0o755)
            out_jsonl = td_path / "meta.jsonl"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(WORKLOAD_PY),
                    "metadata",
                    "--hogman-bin",
                    str(fake_bin),
                    "--repo-dir",
                    str(BENCH_DIR.parent),
                    "--reproduce-cmd",
                    "sudo bench/run-bench.sh --duration 15",
                    "--out",
                    str(out_jsonl),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rec = json.loads(out_jsonl.read_text(encoding="utf-8").strip())
            self.assertEqual(rec["type"], "run_metadata")
            self.assertEqual(len(rec["hogman_bin_sha256"]), 64)
            self.assertIn("hogman 2.0.0-bench", rec["hogman_version"])
            self.assertIn("python", rec["tool_versions"])
            self.assertTrue(rec["timestamp_utc"].endswith("Z"))

    def test_report_renders_provenance_all_percentiles_and_balanced_wins(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hogman-report-test-") as td:
            td_path = Path(td)
            in_jsonl = td_path / "results.jsonl"
            out_md = td_path / "summary.md"
            out_json = td_path / "summary.json"

            sample_records: List[Dict[str, Any]] = [
                {
                    "type": "run_metadata",
                    "timestamp_utc": "2026-12-29T12:00:00Z",
                    "git_commit": "e8f4a6e652ba4bd7923439cd1eaa6b3a23127022",
                    "git_dirty": False,
                    "hogman_bin_sha256": "a" * 64,
                    "hogman_version": "hogman 2.0.0",
                    "uname": "Linux 6.8.0 x86_64",
                    "kernel": "6.8.0",
                    "cpu_model": "AMD EPYC Bench",
                    "cpu_count": 4,
                    "ram_mib": 8192,
                    "tool_versions": {
                        "wireguard_go": "wireguard-go v0.0.20230223",
                        "wg": "wireguard-tools v1.0.20210914",
                        "tc": "tc utility, iproute2-6.1.0",
                        "conntrack": "conntrack v1.4.8",
                        "python": "3.12.3",
                    },
                    "reproduce_cmd": "sudo bench/run-bench.sh --duration 15 --bulk-mib 50",
                },
                # clean_20ms_quiet: kernel-wg wins raw encrypted throughput, CPU/RSS, and quiet UDP floor
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "direct",
                    "workload": "bulk_tcp",
                    "throughput_mbps": 920.5,
                    "delivery_pct": 100.0,
                    "sent": 52428800,
                    "received": 52428800,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "kernel-wg",
                    "workload": "bulk_tcp",
                    "throughput_mbps": 780.2,
                    "delivery_pct": 100.0,
                    "sent": 52428800,
                    "received": 52428800,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "kernel-wg",
                    "workload": "udp_datagrams",
                    "min_ms": 20.1,
                    "p50_ms": 20.4,
                    "p95_ms": 20.9,
                    "p99_ms": 21.3,
                    "max_ms": 22.0,
                    "mean_ms": 20.5,
                    "jitter_ms": 0.18,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 450,
                    "received": 450,
                    "delivery_pct": 100.0,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "wireguard-go",
                    "workload": "bulk_tcp",
                    "throughput_mbps": 310.4,
                    "delivery_pct": 100.0,
                    "sent": 52428800,
                    "received": 52428800,
                    "cpu_pct": 84.0,
                    "peak_rss_kib": 49152,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "wireguard-go",
                    "workload": "udp_datagrams",
                    "min_ms": 20.4,
                    "p50_ms": 21.1,
                    "p95_ms": 22.8,
                    "p99_ms": 24.1,
                    "max_ms": 27.0,
                    "mean_ms": 21.3,
                    "jitter_ms": 0.45,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 450,
                    "received": 450,
                    "delivery_pct": 100.0,
                    "cpu_pct": 6.2,
                    "peak_rss_kib": 40960,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "hogman-game",
                    "workload": "udp_datagrams",
                    "min_ms": 20.5,
                    "p50_ms": 21.5,
                    "p95_ms": 23.2,
                    "p99_ms": 25.0,
                    "max_ms": 28.4,
                    "mean_ms": 21.7,
                    "jitter_ms": 0.51,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 450,
                    "received": 450,
                    "delivery_pct": 100.0,
                    "cpu_pct": 9.5,
                    "peak_rss_kib": 65536,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "hogman-stream",
                    "workload": "bulk_tcp",
                    "throughput_mbps": 285.0,
                    "delivery_pct": 100.0,
                    "sent": 52428800,
                    "received": 52428800,
                    "cpu_pct": 92.0,
                    "peak_rss_kib": 71680,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_quiet",
                    "system": "hogman-web",
                    "workload": "http_share",
                    "min_ms": 21.0,
                    "p50_ms": 22.3,
                    "p95_ms": 24.5,
                    "p99_ms": 26.2,
                    "max_ms": 29.0,
                    "mean_ms": 22.5,
                    "jitter_ms": 0.62,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 30,
                    "received": 30,
                    "delivery_pct": 100.0,
                    "throughput_mbps": 240.0,
                    "cpu_pct": 88.0,
                    "peak_rss_kib": 73728,
                },
                # clean_20ms_saturated: hogman-game wins tail latency vs wireguard-go
                {
                    "type": "measurement",
                    "profile": "clean_20ms_saturated",
                    "system": "wireguard-go",
                    "workload": "tcp_ticks",
                    "min_ms": 24.0,
                    "p50_ms": 58.0,
                    "p95_ms": 145.0,
                    "p99_ms": 210.5,
                    "max_ms": 260.0,
                    "mean_ms": 66.0,
                    "jitter_ms": 22.5,
                    "stutters_gt_150ms": 14,
                    "stutters_gt_150ms_pct": 4.67,
                    "sent": 300,
                    "received": 300,
                    "delivery_pct": 100.0,
                    "throughput_mbps": 295.0,
                    "cpu_pct": 85.0,
                    "peak_rss_kib": 51200,
                },
                {
                    "type": "measurement",
                    "profile": "clean_20ms_saturated",
                    "system": "hogman-game",
                    "workload": "tcp_ticks",
                    "min_ms": 21.0,
                    "p50_ms": 28.5,
                    "p95_ms": 48.0,
                    "p99_ms": 64.2,
                    "max_ms": 88.0,
                    "mean_ms": 31.2,
                    "jitter_ms": 5.1,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 300,
                    "received": 300,
                    "delivery_pct": 100.0,
                    "throughput_mbps": 260.0,
                    "cpu_pct": 94.0,
                    "peak_rss_kib": 75776,
                },
                # lossy_3pct_50ms_quiet
                {
                    "type": "measurement",
                    "profile": "lossy_3pct_50ms_quiet",
                    "system": "wireguard-go",
                    "workload": "tcp_ticks",
                    "min_ms": 50.5,
                    "p50_ms": 54.0,
                    "p95_ms": 185.0,
                    "p99_ms": 310.0,
                    "max_ms": 420.0,
                    "mean_ms": 74.0,
                    "jitter_ms": 26.0,
                    "stutters_gt_150ms": 21,
                    "stutters_gt_150ms_pct": 7.0,
                    "sent": 300,
                    "received": 300,
                    "delivery_pct": 100.0,
                },
                {
                    "type": "measurement",
                    "profile": "lossy_3pct_50ms_quiet",
                    "system": "hogman-game",
                    "workload": "tcp_ticks",
                    "min_ms": 51.0,
                    "p50_ms": 55.0,
                    "p95_ms": 132.0,
                    "p99_ms": 188.0,
                    "max_ms": 240.0,
                    "mean_ms": 63.0,
                    "jitter_ms": 15.0,
                    "stutters_gt_150ms": 8,
                    "stutters_gt_150ms_pct": 2.67,
                    "sent": 300,
                    "received": 300,
                    "delivery_pct": 100.0,
                },
                # nat_rebind_conntrack
                {
                    "type": "measurement",
                    "profile": "nat_rebind_conntrack",
                    "system": "direct",
                    "workload": "tcp_ticks",
                    "min_ms": 20.0,
                    "p50_ms": 20.4,
                    "p95_ms": 21.0,
                    "p99_ms": 22.0,
                    "max_ms": 25.0,
                    "mean_ms": 20.6,
                    "jitter_ms": 0.2,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 300,
                    "received": 250,
                    "delivery_pct": 83.33,
                    "rebind": {"recovered": True, "blackout_ms": 1520.0, "max_gap_ms": 1570.0, "reconnects": 1},
                },
                {
                    "type": "measurement",
                    "profile": "nat_rebind_conntrack",
                    "system": "hogman-game",
                    "workload": "tcp_ticks",
                    "min_ms": 20.5,
                    "p50_ms": 21.8,
                    "p95_ms": 26.0,
                    "p99_ms": 34.0,
                    "max_ms": 48.0,
                    "mean_ms": 22.4,
                    "jitter_ms": 0.8,
                    "stutters_gt_150ms": 0,
                    "stutters_gt_150ms_pct": 0.0,
                    "sent": 300,
                    "received": 298,
                    "delivery_pct": 99.33,
                    "rebind": {"recovered": True, "blackout_ms": 115.0, "max_gap_ms": 165.0, "reconnects": 0},
                },
            ]

            in_jsonl.write_text(
                "\n".join(json.dumps(r) for r in sample_records) + "\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPORT_PY),
                    str(in_jsonl),
                    "--out-md",
                    str(out_md),
                    "--out-json",
                    str(out_json),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            md = out_md.read_text(encoding="utf-8")
            self.assertIn("e8f4a6e652ba4bd7923439cd1eaa6b3a23127022", md)
            self.assertIn("a" * 64, md)
            self.assertIn("Where Kernel WireGuard (`kernel-wg`) Wins", md)
            self.assertIn("Where Hogman (`hogman-game`, `hogman-stream`, `hogman-web`) Wins", md)
            self.assertIn("780.2 Mbps", md)
            self.assertIn("64.20 ms", md)
            self.assertIn("115.0 ms", md)
            for col in ("p50 (ms)", "p95 (ms)", "p99 (ms)", "max (ms)", ">150ms", "Jitter (ms)", "Delivery %", "Throughput (Mbps)", "CPU %", "Peak RSS (MiB)"):
                self.assertIn(col, md)

            summary = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertIn("clean_20ms_quiet", summary["profiles"])
            self.assertIn("nat_rebind_conntrack", summary["profiles"])
            self.assertTrue(summary["where_each_system_wins"]["kernel_wg"])
            self.assertTrue(summary["where_each_system_wins"]["hogman"])


class TestRunBenchScript(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        proc = subprocess.run(["bash", "-n", str(RUN_BENCH_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dry_run_succeeds_without_root_on_bench_urls(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(RUN_BENCH_SH),
                "--dry-run",
                "--registry-url",
                "https://registry.bench.internal:8443",
                "--relay-url",
                "https://relay.bench.internal:8443",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("DRY RUN (safety-check: PASSED)", proc.stdout)
        for token in (
            "bench-host",
            "bench-wan",
            "bench-nat",
            "bench-client",
            "10.200.1.2/24",
            "clean_20ms_quiet",
            "rtt=20ms  loss=0%  saturated=0  mode=standard",
            "lossy_3pct_50ms_saturated",
            "rtt=50ms  loss=3%  saturated=1  mode=standard",
            "nat_rebind_conntrack",
            "rtt=20ms  loss=0%  saturated=0  mode=nat_rebind",
        ):
            self.assertIn(token, proc.stdout)

    def test_dry_run_fails_closed_on_production_urls(self) -> None:
        for reg, rel in (
            ("https://registry.hogman.network", "https://relay.bench.internal:8443"),
            ("https://registry.bench.internal:8443", "https://relay.hogpen.network"),
            ("https://hogman-1.example", "https://relay.bench.internal:8443"),
            ("https://registry.bench.internal:8443", "https://derp1.example"),
        ):
            with self.subTest(reg=reg, rel=rel):
                proc = subprocess.run(
                    [
                        "bash",
                        str(RUN_BENCH_SH),
                        "--dry-run",
                        "--registry-url",
                        reg,
                        "--relay-url",
                        rel,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected fail-closed for {reg}, {rel}")
                self.assertIn("SAFETY CHECK FAILED", proc.stderr)

    def test_dry_run_accepts_force_clean_flag(self) -> None:
        proc = subprocess.run(
            [
                "bash",
                str(RUN_BENCH_SH),
                "--dry-run",
                "--force-clean",
                "--registry-url",
                "https://registry.bench.internal:8443",
                "--relay-url",
                "https://relay.bench.internal:8443",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("DRY RUN (safety-check: PASSED)", proc.stdout)
        self.assertIn("force_clean:  true", proc.stdout)

    def test_dry_run_fails_closed_on_public_ip_literals(self) -> None:
        for reg, rel in (
            ("https://1.1.1.1:8443", "https://relay.bench.internal:8443"),
            ("https://registry.bench.internal:8443", "https://8.8.8.8:8443"),
            ("https://[2606:4700::1]:8443", "https://relay.bench.internal:8443"),
        ):
            with self.subTest(reg=reg, rel=rel):
                proc = subprocess.run(
                    [
                        "bash",
                        str(RUN_BENCH_SH),
                        "--dry-run",
                        "--registry-url",
                        reg,
                        "--relay-url",
                        rel,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected fail-closed for {reg}, {rel}")
                self.assertIn("SAFETY CHECK FAILED", proc.stderr)

    def test_preexisting_netns_fails_closed_without_force_clean_and_preserves_ns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hogman-netns-guard-") as td:
            td_path = Path(td)
            fake_bin = td_path / "bin"
            fake_bin.mkdir()
            ip_log = td_path / "ip.log"

            # Fake `uname` reports Linux so dry-run executes the Linux netns guard on any OS.
            fake_uname = fake_bin / "uname"
            fake_uname.write_text("#!/bin/sh\necho Linux\n", encoding="utf-8")
            os.chmod(fake_uname, 0o755)

            # Fake `ip` logs every call and reports a pre-existing `bench-host` namespace.
            fake_ip = fake_bin / "ip"
            fake_ip.write_text(
                "#!/bin/sh\n"
                f"printf '%s\\n' \"$*\" >> '{ip_log}'\n"
                "if [ \"$1\" = \"netns\" ] && [ \"$2\" = \"list\" ]; then\n"
                "  echo 'bench-host (id: 0)'\n"
                "  echo 'unrelated-ns (id: 1)'\n"
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            os.chmod(fake_ip, 0o755)

            env = dict(os.environ)
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '')}"

            # Without --force-clean: fail closed and never invoke `ip netns del` in cleanup().
            fail_proc = subprocess.run(
                [
                    "bash",
                    str(RUN_BENCH_SH),
                    "--dry-run",
                    "--registry-url",
                    "https://registry.bench.internal:8443",
                    "--relay-url",
                    "https://relay.bench.internal:8443",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(fail_proc.returncode, 0)
            self.assertIn(
                "refusing to destroy pre-existing netns 'bench-host'; pass --force-clean to remove stale bench namespaces",
                fail_proc.stderr,
            )
            calls_without = ip_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("netns list", calls_without)
            self.assertFalse(
                any(c.startswith("netns del") for c in calls_without),
                f"cleanup must not delete pre-existing netns: {calls_without}",
            )

            # With --force-clean: dry-run succeeds and still does not mutate namespaces.
            ip_log.unlink()
            ok_proc = subprocess.run(
                [
                    "bash",
                    str(RUN_BENCH_SH),
                    "--dry-run",
                    "--force-clean",
                    "--registry-url",
                    "https://registry.bench.internal:8443",
                    "--relay-url",
                    "https://relay.bench.internal:8443",
                ],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            self.assertIn("DRY RUN (safety-check: PASSED)", ok_proc.stdout)
            self.assertIn("force_clean:  true", ok_proc.stdout)
            calls_with = ip_log.read_text(encoding="utf-8").splitlines()
            self.assertIn("netns list", calls_with)
            self.assertFalse(
                any(c.startswith("netns del") for c in calls_with),
                f"dry-run must not delete netns even with --force-clean: {calls_with}",
            )


if __name__ == "__main__":
    unittest.main()
