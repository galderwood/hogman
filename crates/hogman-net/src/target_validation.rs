//! Shared local share target validation (SSRF, D-92 game ports, and symlink-safe
//! folder policy) used by both `hogman-cli` (`hogman share`) and `hogman-hostd`.
//!
//! Security invariants:
//! - **Web (`http://`, `https://`) and Game targets**:
//!   - Default allowlist permits ONLY **loopback** (`127.0.0.0/8`, `::1`, `localhost`),
//!     **RFC 1918** (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and
//!     **IPv6 ULA** (`fc00::/7`, excluding cloud IMDS/mesh prefixes).
//!   - Unconditionally refuses IPv4 link-local / cloud metadata (`169.254.0.0/16`),
//!     IPv6 link-local (`fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast
//!     (`224.0.0.0/4`, `ff00::/8`), broadcast/reserved, Alibaba/AWS metadata prefixes,
//!     and public IPs or external hostnames (non-literal hostnames other than `localhost`).
//!   - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unmapped FIRST and checked
//!     against IPv4 rules so `::ffff:169.254.169.254` or `::ffff:8.8.8.8` cannot bypass.
//!   - Always refuses embedded URL credentials (`user:pass@host`) and non-`http`/`https` schemes.
//!   - Always refuses any loopback/local target whose port matches one of `hostd`'s own
//!     bound/configured ports (`forbidden_self_ports` / `forbidden_self_addrs`).
//! - **Folder targets**:
//!   - Must be an absolute path without `..`/`.`/NUL or any dot-prefixed component, must
//!     exist as a real directory, must not be `$HOME` (or an ancestor of `$HOME`), must not
//!     overlap [`SENSITIVE_SYSTEM_DIRS`] or any `forbidden_folder_roots` entry, and walks
//!     every component from root refusing any symlink component (permitting only root-owned
//!     OS compatibility prefix symlinks `/tmp`, `/var`, `/var/run`, `/var/lock` for
//!     intermediate ancestors, never for the share root itself), followed by a caller-supplied
//!     `O_NOFOLLOW | O_NONBLOCK` open + `fstat` directory check on Unix. Non-Unix platforms
//!     fail closed.
//! - **Game targets (D-92)**:
//!   - Valid `SocketAddr` or `localhost:<port>` with non-zero unprivileged port outside
//!     [`GAME_PORT_DENYLIST`], strict `tcp` | `udp` | `tcp_udp` protocol.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use hogman_dag::GameProtocol;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::{Host, Url};

/// Structured error returned by target validation and upstream SSRF checks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TargetValidationError {
    /// Invalid configuration syntax, scheme, port, or folder path policy violation.
    #[error("{0}")]
    Config(String),
    /// SSRF, cloud metadata, IP range, hostname, or self-listener collision violation.
    #[error("{0}")]
    Ssrf(String),
}

/// Minimum allowed target port for Direct-Only game port shares (V1 D-92: unprivileged only).
pub const GAME_PORT_MIN: u16 = 1024;

/// V1 D-92 denylist of sensitive administrative, file-sharing, remote-desktop, and database
/// ports that MUST NEVER be exposed as Direct-Only game shares.
pub const GAME_PORT_DENYLIST: &[u16] = &[
    22, 23, 25, 53, 80, 111, 135, 137, 138, 139, 161, 389, 443, 445, 636, 1433, 1521, 2049, 2375,
    2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017,
];

/// System sensitive directories that MUST NEVER be exposed as a folder share root
/// (neither equal to, inside, nor an ancestor containing any listed path).
#[cfg(unix)]
pub const SENSITIVE_SYSTEM_DIRS: &[&str] = &[
    "/etc",
    "/private/etc",
    "/root",
    "/var/lib",
    "/private/var/lib",
    "/proc",
    "/sys",
    "/dev",
];

/// Returns `true` if `port` is forbidden for a Direct-Only game share (privileged `< 1024`
/// or listed in [`GAME_PORT_DENYLIST`]).
#[inline]
pub fn is_denied_game_port(port: u16) -> bool {
    port < GAME_PORT_MIN || GAME_PORT_DENYLIST.contains(&port)
}

/// Validates that `port` is non-zero, unprivileged (`>= 1024`), and not in [`GAME_PORT_DENYLIST`].
pub fn validate_game_port(port: u16) -> std::result::Result<(), TargetValidationError> {
    if port == 0 {
        return Err(TargetValidationError::Config(format!(
            "game target port must be non-zero ({GAME_PORT_MIN}..=65535)"
        )));
    }
    if is_denied_game_port(port) {
        if port < GAME_PORT_MIN {
            return Err(TargetValidationError::Config(format!(
                "game target port {port} is privileged; must be in {GAME_PORT_MIN}..=65535"
            )));
        }
        return Err(TargetValidationError::Config(format!(
            "game target port {port} is forbidden by the D-92 sensitive-service denylist"
        )));
    }
    Ok(())
}

/// Local-only upstream egress policy enforced on every reverse-proxy and game dial.
///
/// Never configurable from the remote Layer-0/1 authority log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPolicy {
    /// Explicitly opt in to dialing RFC 1918 / IPv6 ULA LAN addresses in addition to loopback.
    /// Defaults to `false` (loopback `127.0.0.1` / `::1` only unless explicitly opted in).
    #[serde(default)]
    pub allow_lan_upstreams: bool,

    /// Explicitly opt in to dialing publicly routable IP addresses.
    /// Defaults to `false` (rejects public IPs by default). Cloud IMDS and
    /// link-local addresses remain unconditionally blocked even when `true`.
    #[serde(default)]
    pub allow_public_upstreams: bool,
}

/// Policy governing local share target validation (`#4395`, D-92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetValidationPolicy {
    /// Permit RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and
    /// IPv6 ULA (`fc00::/7`, excluding unconditionally blocked IMDS/mesh prefixes)
    /// in addition to loopback (`127.0.0.0/8`, `::1`, `localhost`).
    ///
    /// Defaults to `true`. Public IPs, external hostnames, link-local, unspecified,
    /// multicast, and cloud metadata ranges are ALWAYS refused.
    pub allow_lan: bool,
    /// Ports bound or configured by `hogman-hostd` itself (QUIC/iroh listeners,
    /// metrics ports, local admin listeners). Any loopback/local target matching one
    /// of these ports is ALWAYS refused.
    pub forbidden_self_ports: Vec<u16>,
    /// Exact socket addresses bound by `hogman-hostd` itself. Any target matching a
    /// bound `(ip, port)` (or wildcard `0.0.0.0:port` / `[::]:port` on loopback) is
    /// ALWAYS refused.
    pub forbidden_self_addrs: Vec<SocketAddr>,
    /// Sensitive daemon/state directories (config, keys, authority log, ACME storage,
    /// shares/PID/cert-status dirs) that MUST NEVER be exposed as a folder share root
    /// (neither equal to, inside, nor an ancestor containing any listed path).
    pub forbidden_folder_roots: Vec<PathBuf>,
}

impl Default for TargetValidationPolicy {
    fn default() -> Self {
        Self {
            allow_lan: true,
            forbidden_self_ports: Vec::new(),
            forbidden_self_addrs: Vec::new(),
            forbidden_folder_roots: Vec::new(),
        }
    }
}

impl TargetValidationPolicy {
    /// Creates a default policy (loopback + RFC1918 + IPv6 ULA) with the given
    /// forbidden `hostd` self-ports.
    pub fn with_forbidden_self_ports(ports: impl IntoIterator<Item = u16>) -> Self {
        let mut forbidden_self_ports: Vec<u16> = ports.into_iter().filter(|&p| p != 0).collect();
        forbidden_self_ports.sort_unstable();
        forbidden_self_ports.dedup();
        Self {
            allow_lan: true,
            forbidden_self_ports,
            forbidden_self_addrs: Vec::new(),
            forbidden_folder_roots: Vec::new(),
        }
    }

    /// Creates a default policy (loopback + RFC1918 + IPv6 ULA) with `hostd`'s own
    /// forbidden ports and bound socket addresses.
    pub fn with_self_listeners(
        ports: impl IntoIterator<Item = u16>,
        addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> Self {
        let forbidden_self_addrs: Vec<SocketAddr> =
            addrs.into_iter().filter(|a| a.port() != 0).collect();
        let mut forbidden_self_ports: Vec<u16> = ports
            .into_iter()
            .chain(forbidden_self_addrs.iter().map(SocketAddr::port))
            .filter(|&p| p != 0)
            .collect();
        forbidden_self_ports.sort_unstable();
        forbidden_self_ports.dedup();
        Self {
            allow_lan: true,
            forbidden_self_ports,
            forbidden_self_addrs,
            forbidden_folder_roots: Vec::new(),
        }
    }

    /// Appends sensitive directories to [`Self::forbidden_folder_roots`], ignoring empty paths
    /// and avoiding duplicates.
    pub fn with_forbidden_folder_roots(
        mut self,
        roots: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        for root in roots {
            if !root.as_os_str().is_empty() && !self.forbidden_folder_roots.contains(&root) {
                self.forbidden_folder_roots.push(root);
            }
        }
        self
    }

    /// Returns a corresponding [`UpstreamPolicy`] for runtime dial enforcement
    /// (never enabling `allow_public_upstreams`).
    pub const fn to_upstream_policy(&self) -> UpstreamPolicy {
        UpstreamPolicy {
            allow_lan_upstreams: self.allow_lan,
            allow_public_upstreams: false,
        }
    }
}

/// Returns `true` for known cloud metadata hostnames.
pub fn is_blocked_metadata_hostname(normalized_lower_host: &str) -> bool {
    matches!(
        normalized_lower_host,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
    ) || normalized_lower_host.ends_with(".metadata.google.internal")
        || normalized_lower_host.ends_with(".metadata.goog")
}

/// Validates a target hostname string before DNS resolution, rejecting cloud
/// metadata hostnames and malformed values unconditionally.
pub fn validate_upstream_hostname(host: &str) -> std::result::Result<(), TargetValidationError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(TargetValidationError::Ssrf(
            "upstream hostname is empty".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
        return Err(TargetValidationError::Ssrf(
            "upstream hostname contains whitespace or NUL".to_owned(),
        ));
    }

    // Strip optional brackets around IPv6 literal and trailing DNS root dot.
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();

    if is_blocked_metadata_hostname(&normalized) {
        return Err(TargetValidationError::Ssrf(format!(
            "upstream hostname '{normalized}' is a blocked cloud metadata host"
        )));
    }
    Ok(())
}

/// Normalizes an `IpAddr` by unmapping IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// into their canonical IPv4 form so IPv4-mapped SSRF bypasses are impossible.
#[inline]
pub fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_unconditionally_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 ("this network" / unspecified)
    if octets[0] == 0 {
        return true;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure/DO/Oracle IMDS 169.254.169.254,
    // ECS 169.254.170.2, EKS 169.254.170.23, VPC DNS 169.254.169.253, Time Sync .123)
    if v4.is_link_local() {
        return true;
    }
    // Alibaba Cloud IMDS (100.100.100.200)
    if v4 == Ipv4Addr::new(100, 100, 100, 200) {
        return true;
    }
    // Multicast (224.0.0.0/4), broadcast (255.255.255.255), reserved (240.0.0.0/4)
    if v4.is_multicast() || v4.is_broadcast() || octets[0] >= 240 {
        return true;
    }
    false
}

fn is_unconditionally_blocked_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Unspecified (::) and multicast (ff00::/8)
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // Link-local unicast (fe80::/10)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IPv6 IMDS / VPC metadata prefix (fd00:ec2::/32)
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return true;
    }
    // Tailscale IPv6 ULA mesh prefix (fd7a:115c:a1e0::/48) - V1 parity
    if segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0 {
        return true;
    }
    // IPv4-compatible legacy form (::a.b.c.d) - disallow to prevent bypass ambiguity
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && !v6.is_loopback()
    {
        return true;
    }
    false
}

/// Returns `true` if `ip` is unconditionally forbidden (cloud IMDS, link-local,
/// unspecified, broadcast, multicast, or internal reserved metadata ranges).
pub fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => is_unconditionally_blocked_v4(v4),
        IpAddr::V6(v6) => is_unconditionally_blocked_v6(v6),
    }
}

/// Returns `true` if `ip` is a private LAN address (RFC 1918 or IPv6 ULA `fc00::/7`,
/// excluding unconditionally blocked metadata/mesh prefixes).
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    let canonical = unmap_ip(ip);
    if is_unconditionally_blocked_ip(canonical) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Returns `true` if `v4` falls within RFC 6598 CGNAT (`100.64.0.0/10`).
pub fn is_cgnat_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

/// Validates a resolved `IpAddr` against [`UpstreamPolicy`] immediately before dialing.
///
/// Returns the unmapped canonical `IpAddr` if allowed, or [`TargetValidationError::Ssrf`] if denied.
pub fn validate_upstream_ip(
    ip: IpAddr,
    policy: &UpstreamPolicy,
) -> std::result::Result<IpAddr, TargetValidationError> {
    let canonical = unmap_ip(ip);

    if is_unconditionally_blocked_ip(canonical) {
        return Err(TargetValidationError::Ssrf(format!(
            "upstream IP {canonical} is unconditionally blocked (IMDS/link-local/reserved)"
        )));
    }

    if canonical.is_loopback() {
        return Ok(canonical);
    }

    if is_private_lan_ip(canonical) {
        if policy.allow_lan_upstreams {
            return Ok(canonical);
        }
        return Err(TargetValidationError::Ssrf(format!(
            "upstream LAN IP {canonical} rejected by local loopback-only policy"
        )));
    }

    if let IpAddr::V4(v4) = canonical
        && is_cgnat_v4(v4)
    {
        if policy.allow_public_upstreams {
            return Ok(canonical);
        }
        return Err(TargetValidationError::Ssrf(format!(
            "upstream CGNAT IP {canonical} rejected (enable allow_public_upstreams explicitly to permit)"
        )));
    }

    if policy.allow_public_upstreams {
        Ok(canonical)
    } else {
        Err(TargetValidationError::Ssrf(format!(
            "publicly routable upstream IP {canonical} is rejected by default (explicit local opt-in required)"
        )))
    }
}

/// Validates every resolved socket address from DNS (or literal parse) against
/// [`UpstreamPolicy`] before dialing. Fails closed if ANY returned address is forbidden
/// (defeating dual-answer DNS rebinding).
pub fn validate_resolved_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
    policy: &UpstreamPolicy,
) -> std::result::Result<Vec<SocketAddr>, TargetValidationError> {
    validate_upstream_hostname(host)?;
    let mut validated = Vec::new();
    for addr in addrs {
        let canonical_ip = validate_upstream_ip(addr.ip(), policy)?;
        validated.push(SocketAddr::new(canonical_ip, addr.port()));
    }
    if validated.is_empty() {
        return Err(TargetValidationError::Ssrf(format!(
            "DNS lookup for upstream host '{host}' returned zero addresses"
        )));
    }
    Ok(validated)
}

/// Validates a target IP address against [`TargetValidationPolicy`], returning the
/// canonical unmapped [`IpAddr`] (`::ffff:a.b.c.d` unmapped to `a.b.c.d`).
///
/// Always refuses link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified
/// (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), broadcast/reserved,
/// and publicly routable or CGNAT IP addresses.
pub fn validate_target_ip(
    ip: IpAddr,
    policy: &TargetValidationPolicy,
) -> std::result::Result<IpAddr, TargetValidationError> {
    let canonical = unmap_ip(ip);

    if is_unconditionally_blocked_ip(canonical) {
        return Err(TargetValidationError::Ssrf(format!(
            "target IP {canonical} is unconditionally forbidden (link-local, cloud metadata, unspecified, multicast, or reserved)"
        )));
    }

    if canonical.is_loopback() {
        return Ok(canonical);
    }

    if is_private_lan_ip(canonical) {
        if policy.allow_lan {
            return Ok(canonical);
        }
        return Err(TargetValidationError::Ssrf(format!(
            "target LAN IP {canonical} rejected by loopback-only policy"
        )));
    }

    Err(TargetValidationError::Ssrf(format!(
        "target IP {canonical} is not in the allowed local ranges (loopback, RFC1918, or IPv6 ULA)"
    )))
}

/// Checks whether `(ip, is_loopback, port)` collides with one of `hostd`'s own bound
/// or configured ports/addresses.
pub fn check_forbidden_self_target(
    ip: Option<IpAddr>,
    is_loopback: bool,
    port: u16,
    policy: &TargetValidationPolicy,
) -> std::result::Result<(), TargetValidationError> {
    if port == 0 {
        return Err(TargetValidationError::Config(
            "target port must be in 1..=65535, got 0".to_owned(),
        ));
    }

    if policy
        .forbidden_self_addrs
        .iter()
        .any(|addr| addr.port() == port && unmap_ip(addr.ip()).is_unspecified())
    {
        return Err(TargetValidationError::Ssrf(format!(
            "target port {port} collides with hogman-hostd's own wildcard listener"
        )));
    }

    if is_loopback {
        if policy.forbidden_self_ports.contains(&port) {
            return Err(TargetValidationError::Ssrf(format!(
                "target port {port} on loopback is forbidden because it matches hogman-hostd's own port"
            )));
        }
        if policy.forbidden_self_addrs.iter().any(|addr| {
            let bound_ip = unmap_ip(addr.ip());
            addr.port() == port && bound_ip.is_loopback()
        }) {
            return Err(TargetValidationError::Ssrf(format!(
                "target port {port} on loopback collides with hogman-hostd's own listener"
            )));
        }
    }

    if let Some(target_ip) = ip.map(unmap_ip)
        && policy
            .forbidden_self_addrs
            .iter()
            .any(|addr| addr.port() == port && unmap_ip(addr.ip()) == target_ip)
    {
        return Err(TargetValidationError::Ssrf(format!(
            "target {target_ip}:{port} collides with hogman-hostd's own bound address"
        )));
    }

    Ok(())
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
pub fn validate_web_target(
    raw_url: &str,
    policy: &TargetValidationPolicy,
) -> std::result::Result<Url, TargetValidationError> {
    if raw_url.is_empty()
        || raw_url != raw_url.trim()
        || raw_url.bytes().any(|b| b.is_ascii_control())
    {
        return Err(TargetValidationError::Config(
            "web target URL must be non-empty and contain no surrounding whitespace or control characters"
                .to_owned(),
        ));
    }

    let url = Url::parse(raw_url).map_err(|err| {
        TargetValidationError::Config(format!("invalid web target URL {raw_url:?}: {err}"))
    })?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(TargetValidationError::Config(format!(
                "web target URL must use http:// or https:// scheme, got {other}://"
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(TargetValidationError::Config(
            "web target URL must not embed username/password credentials".to_owned(),
        ));
    }

    let (canonical_ip, is_loopback) = match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = validate_target_ip(IpAddr::V4(v4), policy)?;
            (Some(ip), ip.is_loopback())
        }
        Some(Host::Ipv6(v6)) => {
            let ip = validate_target_ip(IpAddr::V6(v6), policy)?;
            (Some(ip), ip.is_loopback())
        }
        Some(Host::Domain(domain)) => {
            validate_upstream_hostname(domain)?;
            if !domain.eq_ignore_ascii_case("localhost") {
                return Err(TargetValidationError::Ssrf(format!(
                    "web target hostname {domain:?} is forbidden; only 'localhost' or an allowed local IP literal (loopback, RFC1918, IPv6 ULA) is permitted"
                )));
            }
            (None, true)
        }
        None => {
            return Err(TargetValidationError::Config(
                "web target URL missing host".to_owned(),
            ));
        }
    };

    let port = url
        .port_or_known_default()
        .ok_or_else(|| TargetValidationError::Config("web target URL missing valid port".to_owned()))?;
    if port == 0 {
        return Err(TargetValidationError::Config(
            "web target URL port must be in 1..=65535, got 0".to_owned(),
        ));
    }

    check_forbidden_self_target(canonical_ip, is_loopback, port, policy)?;
    Ok(url)
}

/// Strictly validates a Direct-Only Game share backend address (`<ip>:<port>` or
/// `localhost:<port>`) against D-92 port restrictions and [`TargetValidationPolicy`].
///
/// Returns the canonical resolved [`SocketAddr`] (unmapping `::ffff:a.b.c.d` and mapping
/// `localhost:<port>` to `127.0.0.1:<port>`).
pub fn validate_game_backend_addr(
    raw: &str,
    policy: &TargetValidationPolicy,
) -> std::result::Result<SocketAddr, TargetValidationError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(TargetValidationError::Config(
            "game backend_addr must be non-empty and contain no whitespace or control characters"
                .to_owned(),
        ));
    }

    let (canonical_ip, port) = if let Ok(sock) = raw.parse::<SocketAddr>() {
        let port = sock.port();
        validate_game_port(port)?;
        let canonical_ip = validate_target_ip(sock.ip(), policy)?;
        (canonical_ip, port)
    } else if let Some((host, port_str)) = raw.split_once(':') {
        if port_str.contains(':') || !host.eq_ignore_ascii_case("localhost") {
            return Err(TargetValidationError::Ssrf(format!(
                "game backend_addr {raw:?} must be a valid local IP:port literal or localhost:<port>"
            )));
        }
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TargetValidationError::Config(format!(
                "game backend_addr {raw:?} has invalid port {port_str:?}"
            )));
        }
        let port: u16 = port_str.parse().map_err(|err| {
            TargetValidationError::Config(format!("game backend_addr {raw:?} has invalid port: {err}"))
        })?;
        validate_game_port(port)?;
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        return Err(TargetValidationError::Config(format!(
            "game backend_addr {raw:?} must be <ip>:<port> or localhost:<port>"
        )));
    };

    check_forbidden_self_target(Some(canonical_ip), canonical_ip.is_loopback(), port, policy)?;
    Ok(SocketAddr::new(canonical_ip, port))
}

/// Strictly validates a Direct-Only Game share backend (`<ip>:<port>` or `localhost:<port>`)
/// paired with a [`GameProtocol`] against D-92 port restrictions and [`TargetValidationPolicy`].
pub fn validate_game_target(
    proto: GameProtocol,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> std::result::Result<(GameProtocol, SocketAddr), TargetValidationError> {
    let addr = validate_game_backend_addr(backend_addr, policy)?;
    Ok((proto, addr))
}

/// Returns `true` for standard root-owned OS compatibility prefix symlinks
/// (e.g. macOS `/var -> private/var`, `/tmp -> private/tmp`; Linux `/var/run -> /run`).
#[cfg(unix)]
pub fn is_allowed_os_compat_symlink_path(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/tmp" | "/var" | "/var/run" | "/var/lock")
    )
}

/// Verifies that a symlink at `cur` inside `parent_dir` is a root-owned OS compatibility
/// symlink inside a root-owned non-group/world-writable parent directory.
#[cfg(unix)]
pub fn verify_trusted_os_compat_symlink(
    cur: &Path,
    parent_dir: &Path,
    lmeta: &std::fs::Metadata,
) -> std::result::Result<bool, TargetValidationError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !is_allowed_os_compat_symlink_path(cur) {
        return Ok(false);
    }
    let pmeta = std::fs::symlink_metadata(parent_dir).map_err(|err| {
        TargetValidationError::Config(format!(
            "failed to stat parent directory {}: {err}",
            parent_dir.display()
        ))
    })?;
    let pmode = pmeta.permissions().mode() & 0o777;
    Ok(lmeta.uid() == 0 && pmeta.uid() == 0 && (pmode & 0o022) == 0)
}

#[cfg(unix)]
fn normalize_path_for_policy(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut clean = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => clean.push(p.as_os_str()),
            Component::RootDir => clean.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            Component::Normal(seg) => clean.push(seg),
        }
    }

    let mut tail = Vec::new();
    let mut probe = clean.as_path();
    loop {
        if let Ok(canon) = std::fs::canonicalize(probe) {
            let mut out = canon;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        match (probe.file_name(), probe.parent()) {
            (Some(name), Some(parent)) if parent != probe => {
                tail.push(name.to_os_string());
                probe = parent;
            }
            _ => break,
        }
    }
    clean
}

#[cfg(unix)]
fn check_no_dot_components(
    path: &Path,
    display_target: &Path,
) -> std::result::Result<(), TargetValidationError> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && seg.as_encoded_bytes().starts_with(b".")
        {
            return Err(TargetValidationError::Config(format!(
                "folder target {} contains forbidden dot-prefixed path component {:?}",
                display_target.display(),
                seg.to_string_lossy()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_folder_path_syntax(path: &Path) -> std::result::Result<(), TargetValidationError> {
    if path.as_os_str().is_empty() {
        return Err(TargetValidationError::Config(
            "folder target path must not be empty".to_owned(),
        ));
    }
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.contains(&0) {
        return Err(TargetValidationError::Config(
            "folder target path must not contain NUL bytes".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(TargetValidationError::Config(format!(
            "folder target {} must be an absolute path",
            path.display()
        )));
    }
    for seg in raw.split(|&b| b == b'/' || b == b'\\') {
        if seg == b"." || seg == b".." {
            return Err(TargetValidationError::Config(format!(
                "folder target {} must not contain '.' or '..' traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Validates a folder target path against syntax, dot-prefixed components, `$HOME`,
/// [`SENSITIVE_SYSTEM_DIRS`], and `policy.forbidden_folder_roots` without requiring
/// the directory to exist on disk yet.
#[cfg(unix)]
pub fn validate_folder_path_policy_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> std::result::Result<(), TargetValidationError> {
    validate_folder_path_syntax(path)?;

    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(TargetValidationError::Config(format!(
                    "folder target {} contains forbidden path component",
                    path.display()
                )));
            }
        }
    }
    if !has_normal {
        return Err(TargetValidationError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }

    check_no_dot_components(path, path)?;
    let norm_root = normalize_path_for_policy(path);
    if norm_root == Path::new("/") {
        return Err(TargetValidationError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }
    check_no_dot_components(&norm_root, path)?;

    if let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) {
        let norm_home = normalize_path_for_policy(home);
        if norm_home != Path::new("/")
            && (norm_root == norm_home || norm_home.starts_with(&norm_root))
        {
            return Err(TargetValidationError::Config(format!(
                "folder target {} must not be or contain $HOME ({})",
                path.display(),
                home.display()
            )));
        }
    }

    for &raw_sens in SENSITIVE_SYSTEM_DIRS {
        let sens = Path::new(raw_sens);
        let norm_sens = normalize_path_for_policy(sens);
        for candidate in [sens, norm_sens.as_path()] {
            if norm_root == candidate
                || norm_root.starts_with(candidate)
                || candidate.starts_with(&norm_root)
            {
                return Err(TargetValidationError::Config(format!(
                    "folder target {} overlaps forbidden system sensitive directory {raw_sens}",
                    path.display()
                )));
            }
        }
    }

    for forb in &policy.forbidden_folder_roots {
        if forb.as_os_str().is_empty() {
            continue;
        }
        let norm_forb = normalize_path_for_policy(forb);
        if norm_root == norm_forb
            || norm_root.starts_with(&norm_forb)
            || norm_forb.starts_with(&norm_root)
        {
            return Err(TargetValidationError::Config(format!(
                "folder target {} overlaps forbidden host/state directory {}",
                path.display(),
                forb.display()
            )));
        }
    }

    Ok(())
}

/// Validates a folder target path against policy (reading `$HOME` from the environment on Unix;
/// failing closed on non-Unix platforms).
pub fn validate_folder_path_policy(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> std::result::Result<(), TargetValidationError> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        validate_folder_path_policy_with_home(path, policy, home.as_deref())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        Err(TargetValidationError::Config(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)"
                .to_owned(),
        ))
    }
}

/// Walks every path component of `path` refusing symlinks (except root-owned OS compatibility
/// prefix symlinks for intermediate ancestors), verifies [`validate_folder_path_policy_with_home`],
/// opens `path` via `open_dir` (callers must pass an `O_NOFOLLOW | O_NONBLOCK` opener),
/// verifies `fstat` confirms a real directory, and re-checks the canonical path against policy.
#[cfg(unix)]
pub fn open_validated_folder_file_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
    open_dir: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> std::result::Result<std::fs::File, TargetValidationError> {
    validate_folder_path_policy_with_home(path, policy, home_dir)?;

    let mut normal_segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => normal_segments.push(seg),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(TargetValidationError::Config(format!(
                    "folder target {} contains forbidden path component",
                    path.display()
                )));
            }
        }
    }

    if normal_segments.is_empty() {
        return Err(TargetValidationError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }

    let mut cur = PathBuf::from("/");
    for (idx, seg) in normal_segments.iter().enumerate() {
        let parent_dir = cur.clone();
        cur.push(seg);
        let is_final = idx + 1 == normal_segments.len();

        let lmeta = std::fs::symlink_metadata(&cur).map_err(|err| {
            TargetValidationError::Config(format!(
                "folder target component {} cannot be accessed: {err}",
                cur.display()
            ))
        })?;

        if lmeta.file_type().is_symlink() {
            if !is_final && verify_trusted_os_compat_symlink(&cur, &parent_dir, &lmeta)? {
                let rmeta = std::fs::metadata(&cur).map_err(|err| {
                    TargetValidationError::Config(format!(
                        "failed to resolve OS compatibility symlink {}: {err}",
                        cur.display()
                    ))
                })?;
                if !rmeta.is_dir() {
                    return Err(TargetValidationError::Config(format!(
                        "folder target ancestor {} is not a directory",
                        cur.display()
                    )));
                }
                continue;
            }
            return Err(TargetValidationError::Config(format!(
                "folder target {} traverses forbidden symlink component {}",
                path.display(),
                cur.display()
            )));
        }

        if !lmeta.is_dir() {
            return Err(TargetValidationError::Config(format!(
                "folder target component {} is not a real directory",
                cur.display()
            )));
        }
    }

    let dir_file = open_dir(path).map_err(|err| {
        TargetValidationError::Config(format!(
            "failed to open folder target {} with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;

    let meta = dir_file.metadata().map_err(|err| {
        TargetValidationError::Config(format!(
            "failed to fstat folder target {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(TargetValidationError::Config(format!(
            "folder target {} is not a directory",
            path.display()
        )));
    }

    // Re-check canonical path after O_NOFOLLOW open to guarantee policy parity.
    if let Ok(canon) = std::fs::canonicalize(path) {
        validate_folder_path_policy_with_home(&canon, policy, home_dir)?;
    }

    Ok(dir_file)
}

/// Validates a static folder share target path against `policy` and explicit `home_dir`
/// using the caller-provided `O_NOFOLLOW | O_NONBLOCK` directory opener.
#[cfg(unix)]
pub fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
    open_dir: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> std::result::Result<PathBuf, TargetValidationError> {
    let _dir = open_validated_folder_file_with_home(path, policy, home_dir, open_dir)?;
    Ok(path.to_path_buf())
}

/// Strictly validates a static folder share target path (reading `$HOME` from the environment
/// on Unix; failing closed on non-Unix platforms).
pub fn validate_folder_target(
    path: &Path,
    policy: &TargetValidationPolicy,
    open_dir: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> std::result::Result<PathBuf, TargetValidationError> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        validate_folder_target_with_home(path, policy, home.as_deref(), open_dir)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy, open_dir);
        Err(TargetValidationError::Config(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)"
                .to_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_ip_policy_blocks_imds_link_local_lan_and_public_by_default() {
        let default_policy = UpstreamPolicy::default();
        assert!(!default_policy.allow_lan_upstreams);
        assert!(!default_policy.allow_public_upstreams);

        let lan_opt_in = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: false,
        };
        let public_opt_in = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: true,
        };

        assert!(validate_upstream_ip("127.0.0.1".parse().unwrap(), &default_policy).is_ok());
        assert!(validate_upstream_ip("::1".parse().unwrap(), &default_policy).is_ok());

        for raw in [
            "192.168.1.50",
            "10.0.0.5",
            "172.16.0.9",
            "fd12:3456:789a::1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_upstream_ip(ip, &default_policy).is_err());
            assert!(validate_upstream_ip(ip, &lan_opt_in).is_ok());
        }

        for raw in [
            "169.254.169.254",
            "169.254.170.2",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fd00:ec2::254",
            "fd00:ec2::1",
            "fe80::1",
            "fd7a:115c:a1e0::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_upstream_ip(ip, &default_policy).is_err());
            assert!(validate_upstream_ip(ip, &public_opt_in).is_err());
        }

        for raw in [
            "1.1.1.1",
            "93.184.216.34",
            "::ffff:8.8.8.8",
            "2606:4700:4700::1111",
            "100.64.0.1",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(validate_upstream_ip(ip, &default_policy).is_err());
            assert!(validate_upstream_ip(ip, &public_opt_in).is_ok());
        }
    }

    #[test]
    fn metadata_hostnames_and_dual_answer_rebinding_fail_closed() {
        let policy = UpstreamPolicy::default();
        assert!(validate_upstream_hostname("metadata.google.internal").is_err());
        assert!(validate_upstream_hostname("METADATA.GOOGLE.INTERNAL.").is_err());
        assert!(validate_upstream_hostname("metadata.goog").is_err());

        let mixed = vec![
            SocketAddr::new("127.0.0.1".parse().unwrap(), 8080),
            SocketAddr::new("169.254.169.254".parse().unwrap(), 8080),
        ];
        assert!(validate_resolved_addrs("rebind.local", mixed, &policy).is_err());
    }

    #[test]
    fn web_target_allowlist_denylist_credentials_and_self_ports() {
        let policy = TargetValidationPolicy::with_self_listeners(
            [9090, 80],
            [SocketAddr::from(([192, 168, 1, 77], 9443))],
        );

        let allowed = [
            "http://127.0.0.1:8080",
            "https://127.0.1.9:8443/app",
            "http://[::1]:3000",
            "http://localhost:8080",
            "https://LOCALHOST:8443",
            "http://10.0.0.5:8080",
            "http://10.255.255.254:8080",
            "http://172.16.0.1:8080",
            "http://172.31.255.254:8080",
            "http://192.168.1.50:8080",
            "http://192.168.1.50:9090",
            "http://[fd00::1]:8080",
            "http://[fc00::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://[::ffff:10.0.0.5]:8080",
        ];
        for raw in allowed {
            assert!(
                validate_web_target(raw, &policy).is_ok(),
                "expected web target {raw:?} to be allowed"
            );
        }

        let refused = [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.1.1:8080",
            "http://100.100.100.200/",
            "http://[fe80::1]:8080",
            "http://[febf::1]:8080",
            "http://[fd00:ec2::254]/",
            "http://[fd7a:115c:a1e0::1]:8080",
            "http://[::ffff:169.254.169.254]:80",
            "http://[::ffff:a9fe:a9fe]:80",
            "http://[::ffff:8.8.8.8]:80",
            "http://[::ffff:0.0.0.0]:80",
            "http://[::ffff:224.0.0.1]:80",
            "http://0.0.0.0:8080",
            "http://0.1.2.3:8080",
            "http://[::]:8080",
            "http://224.0.0.1:8080",
            "http://[ff02::1]:8080",
            "http://255.255.255.255:8080",
            "http://8.8.8.8:80",
            "https://1.1.1.1:443",
            "http://172.15.255.254:8080",
            "http://172.32.0.1:8080",
            "http://100.64.0.1:8080",
            "https://[2606:4700:4700::1111]:443",
            "http://example.com:8080",
            "https://example.com",
            "http://metadata.google.internal/",
            "http://localhost.example.com:8080",
            "http://mybox.local:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://admin@127.0.0.1:8080",
            "https://:secret@192.168.1.50:8443",
            "ftp://127.0.0.1:21",
            "file:///etc/passwd",
            "ws://127.0.0.1:8080",
            "http://127.0.0.1:0",
            " http://127.0.0.1:8080",
            "http://127.0.0.1:9090",
            "http://[::1]:9090",
            "http://localhost:9090",
            "http://[::ffff:127.0.0.1]:9090",
            "http://127.0.0.1/metrics",
            "http://localhost/metrics",
            "https://192.168.1.77:9443",
        ];
        for raw in refused {
            assert!(
                validate_web_target(raw, &policy).is_err(),
                "expected web target {raw:?} to be REFUSED"
            );
        }
    }

    #[test]
    fn game_target_matrix_d92_and_wildcard_self_listeners() {
        let policy = TargetValidationPolicy::with_forbidden_self_ports([25566]);

        let allowed = [
            (GameProtocol::Tcp, "127.0.0.1:25565", "127.0.0.1:25565"),
            (GameProtocol::Udp, "[::1]:2456", "[::1]:2456"),
            (GameProtocol::TcpUdp, "localhost:25565", "127.0.0.1:25565"),
            (GameProtocol::Tcp, "10.0.0.5:25565", "10.0.0.5:25565"),
            (GameProtocol::Udp, "172.16.0.5:7777", "172.16.0.5:7777"),
            (GameProtocol::TcpUdp, "192.168.1.20:27015", "192.168.1.20:27015"),
            (GameProtocol::Tcp, "[fd00::1]:25565", "[fd00::1]:25565"),
            (GameProtocol::Tcp, "[::ffff:127.0.0.1]:25565", "127.0.0.1:25565"),
        ];
        for (proto, addr, expected_addr) in allowed {
            let (got_proto, got_addr) = validate_game_target(proto, addr, &policy)
                .unwrap_or_else(|e| panic!("expected game ({proto:?}, {addr}) to pass: {e}"));
            assert_eq!(got_proto, proto);
            assert_eq!(got_addr, expected_addr.parse::<SocketAddr>().unwrap());
        }

        for bad_addr in [
            "127.0.0.1:0",
            "localhost:0",
            "127.0.0.1:22",
            "127.0.0.1:80",
            "127.0.0.1:443",
            "127.0.0.1:1023",
            "127.0.0.1:2375",
            "127.0.0.1:3306",
            "127.0.0.1:5432",
            "127.0.0.1:6379",
            "localhost:5432",
            "127.0.0.1:25566",
            "[::1]:25566",
            "localhost:25566",
            "[::ffff:127.0.0.1]:25566",
            "169.254.169.254:25565",
            "169.254.1.1:25565",
            "[fe80::1]:25565",
            "[::ffff:169.254.169.254]:25565",
            "[::ffff:8.8.8.8]:25565",
            "8.8.8.8:25565",
            "example.com:25565",
            "0.0.0.0:25565",
            "[::]:25565",
            "224.0.0.1:25565",
            "[ff02::1]:25565",
            "127.0.0.1",
            "localhost:+25565",
        ] {
            assert!(
                validate_game_target(GameProtocol::Tcp, bad_addr, &policy).is_err(),
                "game target {bad_addr:?} must be refused"
            );
        }

        let wildcard_policy = TargetValidationPolicy::with_self_listeners(
            [],
            [
                SocketAddr::from(([0, 0, 0, 0], 7842)),
                SocketAddr::from(([0u16; 8], 7843)),
            ],
        );
        for blocked_web in [
            "http://192.168.1.50:7842",
            "http://10.0.0.5:7842",
            "http://[fd00::1]:7842",
            "http://127.0.0.1:7842",
            "http://localhost:7842",
            "http://192.168.1.50:7843",
            "http://[fd00::1]:7843",
        ] {
            assert!(validate_web_target(blocked_web, &wildcard_policy).is_err());
        }
        for blocked_game in [
            "192.168.1.50:7842",
            "10.0.0.5:7842",
            "[fd00::1]:7842",
            "127.0.0.1:7842",
            "192.168.1.50:7843",
            "[fd00::1]:7843",
        ] {
            assert!(validate_game_target(GameProtocol::Udp, blocked_game, &wildcard_policy).is_err());
        }
        assert!(validate_web_target("http://192.168.1.50:8080", &wildcard_policy).is_ok());
        assert!(validate_web_target("http://[fd00::1]:8080", &wildcard_policy).is_ok());
        assert!(validate_game_target(GameProtocol::Udp, "192.168.1.50:25565", &wildcard_policy).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn folder_validation_enforces_symlinks_dotfiles_home_system_and_forbidden_roots() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NONCE: AtomicU64 = AtomicU64::new(1);

        let n = NONCE.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "hogman-net-folder-val-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);

        let fake_home = base.join("fake-home");
        let home_hogman = fake_home.join(".hogman");
        let home_ssh = fake_home.join(".ssh");
        let home_media_photos = fake_home.join("Media").join("Photos");
        let dot_secret = base.join(".secret");
        let dot_secret_child = dot_secret.join("nested");
        let state_root = base.join("state");
        let state_child = state_root.join("acme");
        let real_dir = base.join("real-share");
        let nested_dir = real_dir.join("child");

        for dir in [
            &fake_home,
            &home_hogman,
            &home_ssh,
            &home_media_photos,
            &dot_secret_child,
            &state_child,
            &nested_dir,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let regular_file = base.join("plain.txt");
        std::fs::write(&regular_file, b"hello").unwrap();

        let policy = TargetValidationPolicy::default()
            .with_forbidden_folder_roots([state_root.clone()]);
        let open_dir = |p: &Path| std::fs::File::open(p);

        assert!(
            validate_folder_target_with_home(&home_media_photos, &policy, Some(&fake_home), open_dir)
                .is_ok()
        );
        assert!(
            validate_folder_target_with_home(&real_dir, &policy, Some(&fake_home), open_dir).is_ok()
        );

        for bad in [
            Path::new(""),
            Path::new("relative/dir"),
            Path::new("/"),
            &base.join("does-not-exist"),
            &regular_file,
            &nested_dir.join(".."),
            &real_dir.join("."),
            &home_hogman,
            &home_ssh,
            &dot_secret,
            &dot_secret_child,
            &fake_home,
            &base,
            &state_root,
            &state_child,
        ] {
            assert!(
                validate_folder_target_with_home(bad, &policy, Some(&fake_home), open_dir).is_err(),
                "expected folder path {} to be refused",
                bad.display()
            );
        }

        for &sys_dir in SENSITIVE_SYSTEM_DIRS {
            assert!(
                validate_folder_target_with_home(
                    Path::new(sys_dir),
                    &policy,
                    Some(&fake_home),
                    open_dir,
                )
                .is_err(),
                "system sensitive directory {sys_dir} must be refused"
            );
        }

        let link_root = base.join("link-root");
        std::os::unix::fs::symlink(&real_dir, &link_root).unwrap();
        assert!(
            validate_folder_target_with_home(&link_root, &policy, Some(&fake_home), open_dir)
                .is_err()
        );
        assert!(
            validate_folder_target_with_home(
                &link_root.join("child"),
                &policy,
                Some(&fake_home),
                open_dir,
            )
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
