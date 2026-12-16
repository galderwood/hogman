//! Lock-free atomic metrics and Prometheus text exposition for `hogman-relay`.

use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Process-wide telemetry counters and gauges for the relay and QAD listeners.
#[derive(Debug, Default)]
pub struct RelayMetrics {
    pub connections_active: AtomicI64,
    pub connections_free_active: AtomicI64,
    pub connections_paid_active: AtomicI64,
    pub groups_active: AtomicI64,
    pub accepts_total: AtomicU64,
    pub disconnects_total: AtomicU64,
    pub auth_denied_total: AtomicU64,
    pub protocol_rejected_total: AtomicU64,
    pub evictions_total: AtomicU64,
    pub revocation_kicks_total: AtomicU64,
    pub tcp_rejected_ip_cap_total: AtomicU64,
    pub packets_forwarded_total: AtomicU64,
    pub bytes_forwarded_total: AtomicU64,
    pub packets_dropped_cross_group_total: AtomicU64,
    pub packets_dropped_queue_full_total: AtomicU64,
    pub packets_rate_limited_total: AtomicU64,
    pub bytes_rate_limited_total: AtomicU64,
    pub pings_dropped_total: AtomicU64,
    pub acl_applied_seq: AtomicU64,
    pub acl_resync_required_total: AtomicU64,
    pub qad_connections_active: AtomicI64,
    pub qad_accepted_total: AtomicU64,
    pub qad_retried_total: AtomicU64,
    pub qad_rejected_cap_total: AtomicU64,
}

impl RelayMetrics {
    /// Creates a zero-initialized metrics collector.
    pub fn new() -> Self {
        Self::default()
    }

    /// Renders all relay and QAD metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);

        write_gauge(
            &mut out,
            "hogman_relay_connections_active",
            "Current active authenticated relay WebSocket connections",
            self.connections_active.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "hogman_relay_connections_free_active",
            "Current active Free-tier relay WebSocket connections",
            self.connections_free_active.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "hogman_relay_connections_paid_active",
            "Current active Paid-tier relay WebSocket connections",
            self.connections_paid_active.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "hogman_relay_groups_active",
            "Current active pen GroupIDs with at least one connected peer",
            self.groups_active.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_accepts_total",
            "Total authenticated relay connections accepted",
            self.accepts_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_disconnects_total",
            "Total relay connections closed",
            self.disconnects_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_auth_denied_total",
            "Total relay authentication/authorization denials",
            self.auth_denied_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_protocol_rejected_total",
            "Total WebSocket upgrades rejected for protocol < V3",
            self.protocol_rejected_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_evictions_total",
            "Total atomic 1-WS-per-peer connection evictions",
            self.evictions_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_revocation_kicks_total",
            "Total live sockets immediately disconnected due to ACL revocation",
            self.revocation_kicks_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_tcp_rejected_ip_cap_total",
            "Total TCP connections rejected by outer per-IP or global cap",
            self.tcp_rejected_ip_cap_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_packets_forwarded_total",
            "Total datagram frames forwarded within a GroupID",
            self.packets_forwarded_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_bytes_forwarded_total",
            "Total WebSocket datagram payload bytes forwarded",
            self.bytes_forwarded_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_packets_dropped_cross_group_total",
            "Total packets dropped because destination peer is absent or in another GroupID",
            self.packets_dropped_cross_group_total
                .load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_packets_dropped_queue_full_total",
            "Total packets dropped because recipient send queue was full",
            self.packets_dropped_queue_full_total
                .load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_packets_rate_limited_total",
            "Total packets dropped by per-device or per-pen rate limiters",
            self.packets_rate_limited_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_bytes_rate_limited_total",
            "Total WebSocket payload bytes dropped by rate limiters",
            self.bytes_rate_limited_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_pings_dropped_total",
            "Total client Ping frames dropped by per-connection Ping rate cap",
            self.pings_dropped_total.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "hogman_relay_acl_applied_seq",
            "Highest sequenced ACL update applied from hogman-registry",
            self.acl_applied_seq.load(Ordering::Relaxed) as i64,
        );
        write_counter(
            &mut out,
            "hogman_relay_acl_resync_required_total",
            "Total ACL delta pushes rejected with 409 due to seq gap",
            self.acl_resync_required_total.load(Ordering::Relaxed),
        );
        write_gauge(
            &mut out,
            "hogman_relay_qad_connections_active",
            "Current active standalone QAD QUIC connections",
            self.qad_connections_active.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_qad_accepted_total",
            "Total QAD connections established",
            self.qad_accepted_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_qad_retried_total",
            "Total QAD Initial packets challenged with QUIC Retry",
            self.qad_retried_total.load(Ordering::Relaxed),
        );
        write_counter(
            &mut out,
            "hogman_relay_qad_rejected_cap_total",
            "Total QAD incoming connections refused due to global or per-IP cap",
            self.qad_rejected_cap_total.load(Ordering::Relaxed),
        );

        out
    }
}

fn write_gauge(out: &mut String, name: &str, help: &str, value: i64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {value}");
}

fn write_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} counter");
    let _ = writeln!(out, "{name} {value}");
}
