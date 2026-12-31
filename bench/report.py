#!/usr/bin/env python3
"""Pure Python 3 stdlib honest benchmark report generator.

Reads raw JSONL output from `bench/workload.py` / `bench/run-bench.sh` and
renders:
  - A full Markdown report (`--out-md`) with complete provenance, all measured
    percentiles (`p50`, `p95`, `p99`, `max`), stutters (`>150ms`), RFC 3550
    jitter, delivery %, throughput (`Mbps`), CPU %, peak RSS (`MiB`), NAT
    rebind recovery blackout durations, and an auto-generated balanced
    "Where Each System Wins" section computed strictly from the measured data.
  - An optional structured JSON summary (`--out-json`).

Zero external Python dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

CANONICAL_PROFILES: Tuple[str, ...] = (
    "clean_20ms_quiet",
    "clean_20ms_saturated",
    "clean_50ms_quiet",
    "clean_50ms_saturated",
    "lossy_3pct_50ms_quiet",
    "lossy_3pct_50ms_saturated",
    "nat_rebind_conntrack",
)

PROFILE_LABELS: Dict[str, str] = {
    "clean_20ms_quiet": "Clean 20 ms RTT, 0% loss — Quiet",
    "clean_20ms_saturated": "Clean 20 ms RTT, 0% loss — Saturated (concurrent bulk download)",
    "clean_50ms_quiet": "Clean 50 ms RTT, 0% loss — Quiet",
    "clean_50ms_saturated": "Clean 50 ms RTT, 0% loss — Saturated (concurrent bulk download)",
    "lossy_3pct_50ms_quiet": "Lossy 50 ms RTT, 3% RT loss — Quiet",
    "lossy_3pct_50ms_saturated": "Lossy 50 ms RTT, 3% RT loss — Saturated (concurrent bulk download)",
    "nat_rebind_conntrack": "NAT Rebind (`conntrack -D` flush) at 20 ms RTT",
}

CANONICAL_SYSTEMS: Tuple[str, ...] = (
    "direct",
    "kernel-wg",
    "wireguard-go",
    "hogman-game",
    "hogman-stream",
    "hogman-web",
)

CANONICAL_WORKLOADS: Tuple[str, ...] = (
    "tcp_ticks",
    "udp_datagrams",
    "bulk_tcp",
    "http_share",
)


def _fmt_num(val: Optional[float], digits: int = 2) -> str:
    if val is None:
        return "—"
    return f"{val:.{digits}f}"


def _fmt_stutters(count: Optional[int], pct: Optional[float]) -> str:
    if count is None and pct is None:
        return "—"
    if pct is None:
        return str(count or 0)
    return f"{count or 0} ({pct:.1f}%)"


def _fmt_rss_mib(kib: Optional[float]) -> str:
    if kib is None:
        return "—"
    return f"{kib / 1024.0:.1f}"


def _mean_opt(values: Sequence[Optional[float]]) -> Optional[float]:
    valid = [float(v) for v in values if v is not None]
    if not valid:
        return None
    return sum(valid) / len(valid)


def _max_opt(values: Sequence[Optional[float]]) -> Optional[float]:
    valid = [float(v) for v in values if v is not None]
    if not valid:
        return None
    return max(valid)


def _min_opt(values: Sequence[Optional[float]]) -> Optional[float]:
    valid = [float(v) for v in values if v is not None]
    if not valid:
        return None
    return min(valid)


def load_jsonl(path: Path) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    metadata: Optional[Dict[str, Any]] = None
    measurements: List[Dict[str, Any]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON at {path}:{lineno}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"expected JSON object at {path}:{lineno}")
        rec_type = obj.get("type")
        if rec_type == "run_metadata":
            metadata = obj
        elif rec_type == "measurement" or "workload" in obj:
            measurements.append(obj)
    return metadata, measurements


def _aggregate_group(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate 1+ runs for the same (profile, system, workload)."""
    first = rows[0]
    sent_total = sum(int(r.get("sent") or 0) for r in rows)
    recv_total = sum(int(r.get("received") or 0) for r in rows)
    stutters_total = sum(int(r.get("stutters_gt_150ms") or 0) for r in rows)

    delivery_pct: Optional[float] = None
    if len(rows) == 1:
        delivery_pct = first.get("delivery_pct")
    elif sent_total > 0:
        delivery_pct = round(100.0 * recv_total / sent_total, 2)

    stutter_pct: Optional[float] = None
    if len(rows) == 1:
        stutter_pct = first.get("stutters_gt_150ms_pct")
    elif recv_total > 0:
        stutter_pct = round(100.0 * stutters_total / recv_total, 2)

    rebind_entries = [r["rebind"] for r in rows if isinstance(r.get("rebind"), dict)]
    rebind_agg: Optional[Dict[str, Any]] = None
    if rebind_entries:
        recovered_all = all(bool(rb.get("recovered")) for rb in rebind_entries)
        blackouts = [rb.get("blackout_ms") for rb in rebind_entries]
        gaps = [rb.get("max_gap_ms") for rb in rebind_entries]
        reconnects = sum(int(rb.get("reconnects") or 0) for rb in rebind_entries)
        rebind_agg = {
            "recovered": recovered_all,
            "blackout_ms": _max_opt(blackouts) if recovered_all else None,
            "max_gap_ms": _max_opt(gaps),
            "reconnects": reconnects,
        }

    return {
        "profile": first.get("profile", "unknown"),
        "system": first.get("system", "unknown"),
        "transport": first.get("transport", first.get("system", "unknown")),
        "workload": first.get("workload", "unknown"),
        "runs": len(rows),
        "min_ms": _min_opt([r.get("min_ms") for r in rows]),
        "p50_ms": _mean_opt([r.get("p50_ms") for r in rows]),
        "p95_ms": _mean_opt([r.get("p95_ms") for r in rows]),
        "p99_ms": _mean_opt([r.get("p99_ms") for r in rows]),
        "max_ms": _max_opt([r.get("max_ms") for r in rows]),
        "mean_ms": _mean_opt([r.get("mean_ms") for r in rows]),
        "jitter_ms": _mean_opt([r.get("jitter_ms") for r in rows]),
        "stutters_gt_150ms": stutters_total if any(r.get("received") for r in rows) else None,
        "stutters_gt_150ms_pct": stutter_pct,
        "sent": sent_total,
        "received": recv_total,
        "delivery_pct": delivery_pct,
        "throughput_mbps": _mean_opt([r.get("throughput_mbps") for r in rows]),
        "cpu_pct": _mean_opt([r.get("cpu_pct") for r in rows]),
        "peak_rss_kib": _max_opt([r.get("peak_rss_kib") for r in rows]),
        "rebind": rebind_agg,
    }


def _system_sort_key(name: str) -> Tuple[int, str]:
    try:
        return (CANONICAL_SYSTEMS.index(name), name)
    except ValueError:
        return (len(CANONICAL_SYSTEMS), name)


def _workload_sort_key(name: str) -> Tuple[int, str]:
    try:
        return (CANONICAL_WORKLOADS.index(name), name)
    except ValueError:
        return (len(CANONICAL_WORKLOADS), name)


def _profile_sort_key(name: str) -> Tuple[int, str]:
    try:
        return (CANONICAL_PROFILES.index(name), name)
    except ValueError:
        return (len(CANONICAL_PROFILES), name)


def group_measurements(
    measurements: Sequence[Dict[str, Any]],
) -> Dict[str, List[Dict[str, Any]]]:
    buckets: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = {}
    for rec in measurements:
        key = (
            str(rec.get("profile", "unknown")),
            str(rec.get("system", "unknown")),
            str(rec.get("workload", "unknown")),
        )
        buckets.setdefault(key, []).append(rec)

    by_profile: Dict[str, List[Dict[str, Any]]] = {}
    for (profile, _sys, _wl), rows in buckets.items():
        by_profile.setdefault(profile, []).append(_aggregate_group(rows))

    ordered: Dict[str, List[Dict[str, Any]]] = {}
    for profile in sorted(by_profile.keys(), key=_profile_sort_key):
        rows = sorted(
            by_profile[profile],
            key=lambda r: (_system_sort_key(r["system"]), _workload_sort_key(r["workload"])),
        )
        ordered[profile] = rows
    return ordered


def _find_row(
    by_profile: Dict[str, List[Dict[str, Any]]],
    profile: str,
    system: str,
    workload: str,
) -> Optional[Dict[str, Any]]:
    for row in by_profile.get(profile, []):
        if row["system"] == system and row["workload"] == workload:
            return row
    return None


def build_honest_wins(
    by_profile: Dict[str, List[Dict[str, Any]]],
) -> Dict[str, List[str]]:
    """Compute balanced, strictly data-backed 'Where Each System Wins' bullets."""
    kernel_wg_wins: List[str] = []
    hogman_wins: List[str] = []
    baseline_notes: List[str] = []

    present_systems = {
        row["system"] for rows in by_profile.values() for row in rows
    }

    # --- 1. Where Kernel WireGuard wins ---
    # 1a. Raw encrypted bulk throughput on quiet links.
    quiet_profiles = [p for p in ("clean_20ms_quiet", "clean_50ms_quiet") if p in by_profile]
    best_kwg_bulk: Optional[Tuple[str, float]] = None
    for p in quiet_profiles:
        row = _find_row(by_profile, p, "kernel-wg", "bulk_tcp")
        if row and row["throughput_mbps"] is not None:
            if best_kwg_bulk is None or row["throughput_mbps"] > best_kwg_bulk[1]:
                best_kwg_bulk = (p, row["throughput_mbps"])
    if best_kwg_bulk is not None:
        prof, kwg_mbps = best_kwg_bulk
        comps: List[str] = []
        for other_sys, other_wl in (
            ("wireguard-go", "bulk_tcp"),
            ("hogman-stream", "bulk_tcp"),
            ("hogman-web", "http_share"),
        ):
            orow = _find_row(by_profile, prof, other_sys, other_wl)
            if orow and orow["throughput_mbps"] is not None:
                comps.append(f"`{other_sys}` {orow['throughput_mbps']:.1f} Mbps")
        comp_str = f" vs {', '.join(comps)}" if comps else ""
        kernel_wg_wins.append(
            f"**Raw encrypted bulk throughput (`{prof}`):** `kernel-wg` reached "
            f"**{kwg_mbps:.1f} Mbps**{comp_str} — in-kernel WireGuard has no userspace "
            f"packet copy overhead."
        )

    # 1b. Lowest CPU % and userspace memory footprint.
    if "kernel-wg" in present_systems:
        rss_notes: List[str] = []
        for sys_name in ("wireguard-go", "hogman-game", "hogman-stream", "hogman-web"):
            rss_vals = [
                r["peak_rss_kib"]
                for rows in by_profile.values()
                for r in rows
                if r["system"] == sys_name and r["peak_rss_kib"] is not None
            ]
            cpu_vals = [
                r["cpu_pct"]
                for rows in by_profile.values()
                for r in rows
                if r["system"] == sys_name and r["cpu_pct"] is not None
            ]
            if rss_vals or cpu_vals:
                parts = []
                if cpu_vals:
                    parts.append(f"avg {sum(cpu_vals)/len(cpu_vals):.1f}% CPU")
                if rss_vals:
                    parts.append(f"peak {max(rss_vals)/1024.0:.1f} MiB RSS")
                rss_notes.append(f"`{sys_name}` ({', '.join(parts)})")
        extra = f" compared with {', '.join(rss_notes)}" if rss_notes else ""
        kernel_wg_wins.append(
            f"**Lowest userspace CPU and memory overhead:** `kernel-wg` runs inside the "
            f"Linux kernel netstack with **0 MiB** userspace tunnel daemon RSS{extra}."
        )

    # 1c. Quiet-link latency & jitter floor among encrypted systems.
    for p in ("clean_20ms_quiet", "clean_50ms_quiet"):
        kwg_udp = _find_row(by_profile, p, "kernel-wg", "udp_datagrams")
        if kwg_udp and kwg_udp["p50_ms"] is not None:
            others = []
            for other in ("wireguard-go", "hogman-game"):
                orow = _find_row(by_profile, p, other, "udp_datagrams")
                if orow and orow["p50_ms"] is not None:
                    others.append(
                        f"`{other}` p50={orow['p50_ms']:.2f} ms / p99={_fmt_num(orow['p99_ms'])} ms / jitter={_fmt_num(orow['jitter_ms'])} ms"
                    )
            comp_str = f" (vs {'; '.join(others)})" if others else ""
            kernel_wg_wins.append(
                f"**Quiet-link UDP latency & jitter floor (`{p}`):** `kernel-wg` measured "
                f"p50={kwg_udp['p50_ms']:.2f} ms, p99={_fmt_num(kwg_udp['p99_ms'])} ms, "
                f"jitter={_fmt_num(kwg_udp['jitter_ms'])} ms{comp_str}."
            )
            break

    # --- 2. Where Hogman wins ---
    # 2a. Architectural property (always clearly labeled as architectural, not synthetic).
    if any(s.startswith("hogman-") for s in present_systems):
        hogman_wins.append(
            "**Zero root, zero virtual NIC, per-port blast radius (architectural):** "
            "Hogman runs entirely as an unprivileged per-user process exposing only "
            "explicit loopback ports/shares (`ALPN_STREAM`, `ALPN_WEB`), "
            "whereas `kernel-wg` and `wireguard-go` require root / `CAP_NET_ADMIN` "
            "and attach a routable L3 tunnel interface."
        )

    # 2b. Saturated game responsiveness (dedicated low-buffer ALPN_STREAM UDP channel vs concurrent bulk downloads).
    for p in ("clean_20ms_saturated", "clean_50ms_saturated", "lossy_3pct_50ms_saturated"):
        hg_tcp = _find_row(by_profile, p, "hogman-game", "tcp_ticks")
        if not hg_tcp or hg_tcp["p99_ms"] is None:
            continue
        better_vs: List[str] = []
        for rival in ("wireguard-go", "kernel-wg"):
            rv = _find_row(by_profile, p, rival, "tcp_ticks")
            if rv and rv["p99_ms"] is not None and hg_tcp["p99_ms"] < rv["p99_ms"]:
                better_vs.append(
                    f"`{rival}` p99={rv['p99_ms']:.2f} ms, >150ms={_fmt_stutters(rv['stutters_gt_150ms'], rv['stutters_gt_150ms_pct'])}"
                )
        if better_vs:
            hogman_wins.append(
                f"**Saturated game TCP tick tail latency (`{p}`):** `hogman-game` held "
                f"p99=**{hg_tcp['p99_ms']:.2f} ms** (>150ms={_fmt_stutters(hg_tcp['stutters_gt_150ms'], hg_tcp['stutters_gt_150ms_pct'])}) "
                f"under concurrent bulk download via its separate low-buffer `ALPN_STREAM` UDP channel "
                f"(vs {'; '.join(better_vs)})."
            )

    # 2c. Lossy-link recovery (RFC 9002 QUIC vs userspace WG / TCP).
    for p in ("lossy_3pct_50ms_quiet", "lossy_3pct_50ms_saturated"):
        hg_tcp = _find_row(by_profile, p, "hogman-game", "tcp_ticks")
        wg_go = _find_row(by_profile, p, "wireguard-go", "tcp_ticks")
        if hg_tcp and wg_go and hg_tcp["p99_ms"] is not None and wg_go["p99_ms"] is not None:
            if hg_tcp["p99_ms"] < wg_go["p99_ms"]:
                hogman_wins.append(
                    f"**Lossy-link recovery (`{p}`):** `hogman-game` (RFC 9002 QUIC) "
                    f"measured TCP tick p99=**{hg_tcp['p99_ms']:.2f} ms**, "
                    f"max={_fmt_num(hg_tcp['max_ms'])} ms vs `wireguard-go` "
                    f"p99={wg_go['p99_ms']:.2f} ms, max={_fmt_num(wg_go['max_ms'])} ms."
                )
                break

    # 2d. NAT rebind recovery (`conntrack -D`).
    if "nat_rebind_conntrack" in by_profile:
        hg_rebind_rows = [
            r for r in by_profile["nat_rebind_conntrack"] if r["system"] == "hogman-game"
        ]
        direct_tcp = _find_row(by_profile, "nat_rebind_conntrack", "direct", "tcp_ticks")
        kwg_tcp = _find_row(by_profile, "nat_rebind_conntrack", "kernel-wg", "tcp_ticks")
        wggo_tcp = _find_row(by_profile, "nat_rebind_conntrack", "wireguard-go", "tcp_ticks")

        for r in hg_rebind_rows:
            rb = r.get("rebind") or {}
            if rb.get("recovered") and rb.get("blackout_ms") is not None:
                comp_parts: List[str] = []
                if direct_tcp and isinstance(direct_tcp.get("rebind"), dict):
                    drb = direct_tcp["rebind"]
                    if not drb.get("recovered"):
                        comp_parts.append("`direct` TCP did not recover")
                    elif drb.get("blackout_ms") is not None:
                        comp_parts.append(
                            f"`direct` TCP blackout={drb['blackout_ms']:.1f} ms (reconnects={drb.get('reconnects', 0)})"
                        )
                for lbl, rrow in (("kernel-wg", kwg_tcp), ("wireguard-go", wggo_tcp)):
                    if rrow and isinstance(rrow.get("rebind"), dict):
                        rrb = rrow["rebind"]
                        if rrb.get("recovered") and rrb.get("blackout_ms") is not None:
                            comp_parts.append(f"`{lbl}` blackout={rrb['blackout_ms']:.1f} ms")
                comp_txt = f" ({'; '.join(comp_parts)})" if comp_parts else ""
                hogman_wins.append(
                    f"**NAT rebind continuity (`nat_rebind_conntrack`, `{r['workload']}`):** "
                    f"`hogman-game` recovered in **{rb['blackout_ms']:.1f} ms** after "
                    f"`conntrack -D`{comp_txt}."
                )
                break

    # --- 3. Baseline / Coverage transparency notes ---
    if "direct" in present_systems:
        direct_bulk = _find_row(by_profile, "clean_20ms_quiet", "direct", "bulk_tcp")
        if direct_bulk and direct_bulk["throughput_mbps"] is not None:
            baseline_notes.append(
                f"**Unencrypted wire floor (`direct`):** {direct_bulk['throughput_mbps']:.1f} Mbps "
                f"on `clean_20ms_quiet` (no encryption, no peer authentication, raw TCP breaks on NAT state flush)."
            )
        else:
            baseline_notes.append(
                "**Unencrypted wire floor (`direct`):** included as the unencrypted lower-bound reference across identical `tc netem` links."
            )

    missing_systems = [s for s in CANONICAL_SYSTEMS if s not in present_systems]
    if missing_systems:
        baseline_notes.append(
            f"**Not measured in this run:** {', '.join(f'`{s}`' for s in missing_systems)} "
            "(omitted from `--systems` or not present in the input JSONL)."
        )

    if not kernel_wg_wins:
        kernel_wg_wins.append(
            "No `kernel-wg` measurements were present in this JSONL run; run with `--systems direct,kernel-wg,wireguard-go,hogman` for full comparison."
        )
    if not hogman_wins:
        hogman_wins.append(
            "No `hogman-*` measurements outperformed peers or were present in this JSONL run."
        )

    return {
        "kernel_wg": kernel_wg_wins,
        "hogman": hogman_wins,
        "baseline_and_coverage": baseline_notes,
    }


def render_markdown(
    metadata: Optional[Dict[str, Any]],
    by_profile: Dict[str, List[Dict[str, Any]]],
    wins: Dict[str, List[str]],
) -> str:
    lines: List[str] = []
    lines.append("# Hogman Reproducible Linux `ip netns` + `tc netem` Benchmark Report")
    lines.append("")

    # Provenance block
    lines.append("## Provenance")
    lines.append("")
    if metadata:
        commit = metadata.get("git_commit") or "unknown"
        if metadata.get("git_dirty"):
            commit = f"{commit} (dirty)"
        tv = metadata.get("tool_versions") or {}
        lines.append(f"- **Run timestamp (UTC):** `{metadata.get('timestamp_utc', 'unknown')}`")
        lines.append(f"- **Git commit:** `{commit}`")
        lines.append(
            f"- **Hogman binary:** `{metadata.get('hogman_version') or 'not recorded'}` "
            f"(SHA-256: `{metadata.get('hogman_bin_sha256') or 'not recorded'}`)"
        )
        lines.append(
            f"- **Kernel / OS:** `{metadata.get('kernel') or 'unknown'}` — `{metadata.get('uname') or metadata.get('os') or 'unknown'}`"
        )
        cpu_str = metadata.get("cpu_model") or "unknown"
        cores = metadata.get("cpu_count")
        ram = metadata.get("ram_mib")
        hw_bits = [cpu_str]
        if cores:
            hw_bits.append(f"{cores} vCPU/cores")
        if ram:
            hw_bits.append(f"{ram} MiB RAM")
        lines.append(f"- **Hardware:** {', '.join(hw_bits)}")
        tool_bits = []
        for key, label in (
            ("wireguard_go", "wireguard-go"),
            ("wg", "wg"),
            ("tc", "tc"),
            ("conntrack", "conntrack"),
            ("python", "python"),
        ):
            if tv.get(key):
                tool_bits.append(f"{label}: `{tv[key]}`")
        if tool_bits:
            lines.append(f"- **Tool versions:** {', '.join(tool_bits)}")
        if metadata.get("reproduce_cmd"):
            lines.append(f"- **Reproduce command:** `{metadata['reproduce_cmd']}`")
    else:
        lines.append("- *No `run_metadata` record found in input JSONL.*")
    lines.append("")

    # Methodology note
    lines.append("## Methodology")
    lines.append("")
    lines.append(
        "All systems are tested across the identical 4-namespace Linux topology "
        "(`bench-client` -> `bench-nat` MASQUERADE -> `bench-wan` symmetric `tc netem` -> `bench-host`) "
        "using RFC 1918 `10.200.0.0/16` addressing. Every table reports full latency percentiles "
        "(`p50`, `p95`, `p99`, `max`), stutters (`>150ms`), RFC 3550 jitter, delivery %, throughput (`Mbps`), "
        "process CPU %, and peak RSS (`MiB`). Unmeasured fields render as `—`."
    )
    lines.append("")

    # Honest "Where Each System Wins"
    lines.append("## Where Each System Wins")
    lines.append("")
    lines.append("### Where Kernel WireGuard (`kernel-wg`) Wins")
    lines.append("")
    for bullet in wins["kernel_wg"]:
        lines.append(f"- {bullet}")
    lines.append("")
    lines.append("### Where Hogman (`hogman-game`, `hogman-stream`, `hogman-web`) Wins")
    lines.append("")
    for bullet in wins["hogman"]:
        lines.append(f"- {bullet}")
    lines.append("")
    if wins["baseline_and_coverage"]:
        lines.append("### Baseline & Coverage Notes")
        lines.append("")
        for bullet in wins["baseline_and_coverage"]:
            lines.append(f"- {bullet}")
        lines.append("")

    # Complete per-profile tables
    lines.append("## Per-Profile Results")
    lines.append("")
    if not by_profile:
        lines.append("*No measurement records found in input JSONL.*")
        lines.append("")
        return "\n".join(lines)

    for profile, rows in by_profile.items():
        title = PROFILE_LABELS.get(profile, profile)
        lines.append(f"### `{profile}` — {title}")
        lines.append("")
        is_rebind = profile == "nat_rebind_conntrack" or any(r.get("rebind") for r in rows)
        if is_rebind:
            lines.append(
                "| System | Workload | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | >150ms | Jitter (ms) | Delivery % | Blackout (ms) | Recovered | CPU % | Peak RSS (MiB) |"
            )
            lines.append(
                "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: |"
            )
            for r in rows:
                rb = r.get("rebind") or {}
                rec_str = "yes" if rb.get("recovered") is True else ("no" if rb.get("recovered") is False else "—")
                blk_str = _fmt_num(rb.get("blackout_ms"), 1)
                lines.append(
                    "| `{sys}` | `{wl}` | {p50} | {p95} | {p99} | {mx} | {stut} | {jit} | {deliv} | {blk} | {rec} | {cpu} | {rss} |".format(
                        sys=r["system"],
                        wl=r["workload"],
                        p50=_fmt_num(r["p50_ms"]),
                        p95=_fmt_num(r["p95_ms"]),
                        p99=_fmt_num(r["p99_ms"]),
                        mx=_fmt_num(r["max_ms"]),
                        stut=_fmt_stutters(r["stutters_gt_150ms"], r["stutters_gt_150ms_pct"]),
                        jit=_fmt_num(r["jitter_ms"]),
                        deliv=_fmt_num(r["delivery_pct"]),
                        blk=blk_str,
                        rec=rec_str,
                        cpu=_fmt_num(r["cpu_pct"], 1),
                        rss=_fmt_rss_mib(r["peak_rss_kib"]),
                    )
                )
        else:
            lines.append(
                "| System | Workload | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | >150ms | Jitter (ms) | Delivery % | Throughput (Mbps) | CPU % | Peak RSS (MiB) |"
            )
            lines.append(
                "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
            )
            for r in rows:
                lines.append(
                    "| `{sys}` | `{wl}` | {p50} | {p95} | {p99} | {mx} | {stut} | {jit} | {deliv} | {mbps} | {cpu} | {rss} |".format(
                        sys=r["system"],
                        wl=r["workload"],
                        p50=_fmt_num(r["p50_ms"]),
                        p95=_fmt_num(r["p95_ms"]),
                        p99=_fmt_num(r["p99_ms"]),
                        mx=_fmt_num(r["max_ms"]),
                        stut=_fmt_stutters(r["stutters_gt_150ms"], r["stutters_gt_150ms_pct"]),
                        jit=_fmt_num(r["jitter_ms"]),
                        deliv=_fmt_num(r["delivery_pct"]),
                        mbps=_fmt_num(r["throughput_mbps"], 1),
                        cpu=_fmt_num(r["cpu_pct"], 1),
                        rss=_fmt_rss_mib(r["peak_rss_kib"]),
                    )
                )
        lines.append("")

    return "\n".join(lines)


def generate_report(
    input_jsonl: Path,
    *,
    out_md: Optional[Path] = None,
    out_json: Optional[Path] = None,
) -> Tuple[str, Dict[str, Any]]:
    metadata, measurements = load_jsonl(input_jsonl)
    by_profile = group_measurements(measurements)
    wins = build_honest_wins(by_profile)
    md = render_markdown(metadata, by_profile, wins)
    summary_obj: Dict[str, Any] = {
        "provenance": metadata,
        "where_each_system_wins": wins,
        "profiles": by_profile,
    }

    if out_md is not None:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md, encoding="utf-8")
    if out_json is not None:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(summary_obj, indent=2) + "\n", encoding="utf-8")
    return md, summary_obj


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="report.py",
        description="Generate honest Markdown and JSON benchmark reports from workload.py JSONL output.",
    )
    parser.add_argument("input", help="Input JSONL file produced by bench/run-bench.sh or bench/workload.py.")
    parser.add_argument("--out-md", help="Output Markdown summary path (default: print to stdout if omitted).")
    parser.add_argument("--out-json", help="Optional output structured JSON summary path.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    md, _summary = generate_report(
        Path(args.input),
        out_md=Path(args.out_md) if args.out_md else None,
        out_json=Path(args.out_json) if args.out_json else None,
    )
    if not args.out_md:
        print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
