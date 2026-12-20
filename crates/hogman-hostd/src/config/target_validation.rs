//! Strict local target validation for `hogman-hostd` and `hogman share` (`#4395`, D-92).
//!
//! Exported publicly from `hogman_hostd::config` so `hogman-cli` (`hogman share`)
//! validates user-supplied Web, Folder, and Game targets with the exact same rules
//! that `hogman-hostd` enforces at startup and on every `SIGHUP` reload.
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
//!   - Must be an absolute path without `..`/`.`/NUL or any dot-prefixed component
//!     (`.hogman`, `.ssh`, `.gnupg`, `.config`, `.secret`, etc.), must exist as a real
//!     directory, must not be `$HOME` (or an ancestor of `$HOME`), must not overlap
//!     system sensitive directories (`/etc`, `/private/etc`, `/root`, `/var/lib`,
//!     `/private/var/lib`, `/proc`, `/sys`, `/dev`) or any `forbidden_folder_roots`
//!     entry (state/key/ACME/config/PID directories), and walks every component from root
//!     refusing any symlink component (permitting only root-owned OS compatibility prefix
//!     symlinks `/tmp`, `/var`, `/var/run`, `/var/lock` for intermediate ancestors, never
//!     for the share root itself), followed by an `O_NOFOLLOW | O_NONBLOCK` open + `fstat`
//!     directory check on Unix. Non-Unix platforms fail closed.
//! - **Game targets (D-92)**:
//!   - Valid `SocketAddr` or `localhost:<port>` with non-zero unprivileged port outside
//!     [`crate::config::GAME_PORT_DENYLIST`], strict `tcp` | `udp` | `tcp_udp` protocol.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use url::{Host, Url};

use crate::config::{GAME_PORT_MIN, GameProtocol, is_denied_game_port};
use crate::ssrf::{
    UpstreamPolicy, is_private_lan_ip, is_unconditionally_blocked_ip, unmap_ip,
    validate_upstream_hostname,
};
use crate::{HostdError, Result};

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

/// Validates a target IP address against [`TargetValidationPolicy`], returning the
/// canonical unmapped [`IpAddr`] (`::ffff:a.b.c.d` unmapped to `a.b.c.d`).
///
/// Always refuses link-local/IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified
/// (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), broadcast/reserved,
/// and publicly routable or CGNAT IP addresses.
pub fn validate_target_ip(ip: IpAddr, policy: &TargetValidationPolicy) -> Result<IpAddr> {
    let canonical = unmap_ip(ip);

    if is_unconditionally_blocked_ip(canonical) {
        return Err(HostdError::Ssrf(format!(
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
        return Err(HostdError::Ssrf(format!(
            "target LAN IP {canonical} rejected by loopback-only policy"
        )));
    }

    Err(HostdError::Ssrf(format!(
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
) -> Result<()> {
    if port == 0 {
        return Err(HostdError::Config(
            "target port must be in 1..=65535, got 0".to_owned(),
        ));
    }

    if policy
        .forbidden_self_addrs
        .iter()
        .any(|addr| addr.port() == port && unmap_ip(addr.ip()).is_unspecified())
    {
        return Err(HostdError::Ssrf(format!(
            "target port {port} collides with hogman-hostd's own wildcard listener"
        )));
    }

    if is_loopback {
        if policy.forbidden_self_ports.contains(&port) {
            return Err(HostdError::Ssrf(format!(
                "target port {port} on loopback is forbidden because it matches hogman-hostd's own port"
            )));
        }
        if policy.forbidden_self_addrs.iter().any(|addr| {
            let bound_ip = unmap_ip(addr.ip());
            addr.port() == port && bound_ip.is_loopback()
        }) {
            return Err(HostdError::Ssrf(format!(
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
        return Err(HostdError::Ssrf(format!(
            "target {target_ip}:{port} collides with hogman-hostd's own bound address"
        )));
    }

    Ok(())
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
///
/// Refuses:
/// - non-`http`/`https` schemes
/// - embedded username or password credentials (`user:pass@host`)
/// - external / non-literal hostnames other than exact `localhost`
/// - public IPs, CGNAT, link-local / IMDS (`169.254.0.0/16`, `fe80::/10`), unspecified
///   (`0.0.0.0/8`, `::`), multicast (`224.0.0.0/4`, `ff00::/8`), and `::ffff:*` mapped bypasses
/// - port `0` or any loopback/local port matching `policy.forbidden_self_ports`
pub fn validate_web_target(raw_url: &str, policy: &TargetValidationPolicy) -> Result<Url> {
    if raw_url.is_empty()
        || raw_url != raw_url.trim()
        || raw_url.bytes().any(|b| b.is_ascii_control())
    {
        return Err(HostdError::Config(
            "web target URL must be non-empty and contain no surrounding whitespace or control characters"
                .to_owned(),
        ));
    }

    let url = Url::parse(raw_url).map_err(|err| {
        HostdError::Config(format!("invalid web target URL {raw_url:?}: {err}"))
    })?;

    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(HostdError::Config(format!(
                "web target URL must use http:// or https:// scheme, got {other}://"
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(HostdError::Config(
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
                return Err(HostdError::Ssrf(format!(
                    "web target hostname {domain:?} is forbidden; only 'localhost' or an allowed local IP literal (loopback, RFC1918, IPv6 ULA) is permitted"
                )));
            }
            (None, true)
        }
        None => {
            return Err(HostdError::Config("web target URL missing host".to_owned()));
        }
    };

    let port = url
        .port_or_known_default()
        .ok_or_else(|| HostdError::Config("web target URL missing valid port".to_owned()))?;
    if port == 0 {
        return Err(HostdError::Config(
            "web target URL port must be in 1..=65535, got 0".to_owned(),
        ));
    }

    check_forbidden_self_target(canonical_ip, is_loopback, port, policy)?;
    Ok(url)
}

/// Strictly parses a Game share transport protocol string (`"tcp"`, `"udp"`, or `"tcp_udp"`).
pub fn parse_game_protocol(raw: &str) -> Result<GameProtocol> {
    match raw {
        "tcp" => Ok(GameProtocol::Tcp),
        "udp" => Ok(GameProtocol::Udp),
        "tcp_udp" => Ok(GameProtocol::TcpUdp),
        other => Err(HostdError::Config(format!(
            "invalid game protocol {other:?}; expected one of \"tcp\", \"udp\", or \"tcp_udp\""
        ))),
    }
}

/// Strictly validates a Direct-Only Game share backend address (`<ip>:<port>` or
/// `localhost:<port>`) against D-92 port restrictions and [`TargetValidationPolicy`].
///
/// Returns the canonical resolved [`SocketAddr`] (unmapping `::ffff:a.b.c.d` and mapping
/// `localhost:<port>` to `127.0.0.1:<port>`).
pub fn validate_game_backend_addr(
    raw: &str,
    policy: &TargetValidationPolicy,
) -> Result<SocketAddr> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(HostdError::Config(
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
            return Err(HostdError::Ssrf(format!(
                "game backend_addr {raw:?} must be a valid local IP:port literal or localhost:<port>"
            )));
        }
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HostdError::Config(format!(
                "game backend_addr {raw:?} has invalid port {port_str:?}"
            )));
        }
        let port: u16 = port_str.parse().map_err(|err| {
            HostdError::Config(format!("game backend_addr {raw:?} has invalid port: {err}"))
        })?;
        validate_game_port(port)?;
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        return Err(HostdError::Config(format!(
            "game backend_addr {raw:?} must be <ip>:<port> or localhost:<port>"
        )));
    };

    check_forbidden_self_target(Some(canonical_ip), canonical_ip.is_loopback(), port, policy)?;
    Ok(SocketAddr::new(canonical_ip, port))
}

/// Strictly validates both game transport protocol and backend address (`D-92`).
pub fn validate_game_target(
    game_proto: &str,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> Result<(GameProtocol, SocketAddr)> {
    let proto = parse_game_protocol(game_proto)?;
    let addr = validate_game_backend_addr(backend_addr, policy)?;
    Ok((proto, addr))
}

fn validate_game_port(port: u16) -> Result<()> {
    if port == 0 {
        return Err(HostdError::Config(
            "game target port must be non-zero (1024..=65535)".to_owned(),
        ));
    }
    if is_denied_game_port(port) {
        if port < GAME_PORT_MIN {
            return Err(HostdError::Config(format!(
                "game target port {port} is privileged; must be in {GAME_PORT_MIN}..=65535"
            )));
        }
        return Err(HostdError::Config(format!(
            "game target port {port} is forbidden by the D-92 sensitive-service denylist"
        )));
    }
    Ok(())
}

/// Returns `true` for standard root-owned OS compatibility prefix symlinks
/// (e.g. macOS `/var -> private/var`, `/tmp -> private/tmp`; Linux `/var/run -> /run`).
#[cfg(unix)]
pub(crate) fn is_allowed_os_compat_symlink_path(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/tmp" | "/var" | "/var/run" | "/var/lock")
    )
}

/// Verifies that a symlink at `cur` inside `parent_dir` is a root-owned OS compatibility
/// symlink inside a root-owned non-group/world-writable parent directory.
#[cfg(unix)]
pub(crate) fn verify_trusted_os_compat_symlink(
    cur: &Path,
    parent_dir: &Path,
    lmeta: &std::fs::Metadata,
) -> Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if !is_allowed_os_compat_symlink_path(cur) {
        return Ok(false);
    }
    let pmeta = std::fs::symlink_metadata(parent_dir).map_err(|err| {
        HostdError::Config(format!(
            "failed to stat parent directory {}: {err}",
            parent_dir.display()
        ))
    })?;
    let pmode = pmeta.permissions().mode() & 0o777;
    Ok(lmeta.uid() == 0 && pmeta.uid() == 0 && (pmode & 0o022) == 0)
}

/// System sensitive directories that MUST NEVER be exposed as a folder share root
/// (neither equal to, inside, nor an ancestor containing any listed path).
#[cfg(unix)]
const SENSITIVE_SYSTEM_DIRS: &[&str] = &[
    "/etc",
    "/private/etc",
    "/root",
    "/var/lib",
    "/private/var/lib",
    "/proc",
    "/sys",
    "/dev",
];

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
fn check_no_dot_components(path: &Path, display_target: &Path) -> Result<()> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && seg.as_encoded_bytes().starts_with(b".")
        {
            return Err(HostdError::Config(format!(
                "folder target {} contains forbidden dot-prefixed path component {:?}",
                display_target.display(),
                seg.to_string_lossy()
            )));
        }
    }
    Ok(())
}

/// Validates a folder target path against syntax, dot-prefixed components, `$HOME`,
/// system sensitive directories, and `policy.forbidden_folder_roots` without requiring
/// the directory to exist on disk yet.
#[cfg(unix)]
pub(crate) fn validate_folder_path_policy_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> Result<()> {
    validate_folder_path_syntax(path)?;

    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(HostdError::Config(format!(
                    "folder target {} contains forbidden path component",
                    path.display()
                )));
            }
        }
    }
    if !has_normal {
        return Err(HostdError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }

    check_no_dot_components(path, path)?;
    let norm_root = normalize_path_for_policy(path);
    if norm_root == Path::new("/") {
        return Err(HostdError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }
    check_no_dot_components(&norm_root, path)?;

    if let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) {
        let norm_home = normalize_path_for_policy(home);
        if norm_home != Path::new("/")
            && (norm_root == norm_home || norm_home.starts_with(&norm_root))
        {
            return Err(HostdError::Config(format!(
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
                return Err(HostdError::Config(format!(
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
            return Err(HostdError::Config(format!(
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
pub(crate) fn validate_folder_path_policy(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> Result<()> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        validate_folder_path_policy_with_home(path, policy, home.as_deref())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        Err(HostdError::Config(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)".to_owned(),
        ))
    }
}

/// Validates a static folder share target path:
/// - non-empty, no NUL bytes, strictly absolute (`path.is_absolute()`)
/// - no `..`, `.`, or dot-prefixed components (`.hogman`, `.ssh`, `.gnupg`, `.config`, `.secret`),
///   and not the filesystem root `/`
/// - refuses `$HOME` itself (or an ancestor of `$HOME`), system sensitive directories (`/etc`,
///   `/private/etc`, `/root`, `/var/lib`, `/private/var/lib`, `/proc`, `/sys`, `/dev`), and any
///   path equal to, inside, or containing any entry in `policy.forbidden_folder_roots`
/// - walks every component from root refusing any symlink component (allowing only
///   root-owned OS compatibility symlinks `/tmp`, `/var`, `/var/run`, `/var/lock`
///   for intermediate ancestors — NEVER for the share root directory itself)
/// - opens the target directory on Unix with `O_NOFOLLOW | O_NONBLOCK` and verifies
///   `fstat` confirms a real directory.
/// - fails closed on non-Unix platforms until native reparse-point confinement is implemented.
pub fn validate_folder_target(path: &Path, policy: &TargetValidationPolicy) -> Result<PathBuf> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        validate_folder_target_with_home(path, policy, home.as_deref())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        Err(HostdError::Config(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)".to_owned(),
        ))
    }
}

#[cfg(unix)]
pub(crate) fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> Result<PathBuf> {
    let _dir = open_validated_folder_file(path, policy, home_dir)?;
    Ok(path.to_path_buf())
}

/// Validates `path` with [`validate_folder_target`] and returns an already-opened
/// `cap_std::fs::Dir` handle created from the `O_NOFOLLOW`-verified directory FD
/// on Unix (eliminating TOCTOU between validation and folder serving).
pub fn open_validated_folder_dir(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> Result<cap_std::fs::Dir> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let dir_file = open_validated_folder_file(path, policy, home.as_deref())?;
        Ok(cap_std::fs::Dir::from_std_file(dir_file))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        Err(HostdError::Config(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)".to_owned(),
        ))
    }
}

#[cfg(unix)]
fn open_validated_folder_file(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    validate_folder_path_policy_with_home(path, policy, home_dir)?;

    let mut normal_segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => normal_segments.push(seg),
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(HostdError::Config(format!(
                    "folder target {} contains forbidden path component",
                    path.display()
                )));
            }
        }
    }

    if normal_segments.is_empty() {
        return Err(HostdError::Config(
            "folder target must not be the filesystem root '/'".to_owned(),
        ));
    }

    let mut cur = PathBuf::from("/");
    for (idx, seg) in normal_segments.iter().enumerate() {
        let parent_dir = cur.clone();
        cur.push(seg);
        let is_final = idx + 1 == normal_segments.len();

        let lmeta = std::fs::symlink_metadata(&cur).map_err(|err| {
            HostdError::Config(format!(
                "folder target component {} cannot be accessed: {err}",
                cur.display()
            ))
        })?;

        if lmeta.file_type().is_symlink() {
            if !is_final && verify_trusted_os_compat_symlink(&cur, &parent_dir, &lmeta)? {
                let rmeta = std::fs::metadata(&cur).map_err(|err| {
                    HostdError::Config(format!(
                        "failed to resolve OS compatibility symlink {}: {err}",
                        cur.display()
                    ))
                })?;
                if !rmeta.is_dir() {
                    return Err(HostdError::Config(format!(
                        "folder target ancestor {} is not a directory",
                        cur.display()
                    )));
                }
                continue;
            }
            return Err(HostdError::Config(format!(
                "folder target {} traverses forbidden symlink component {}",
                path.display(),
                cur.display()
            )));
        }

        if !lmeta.is_dir() {
            return Err(HostdError::Config(format!(
                "folder target component {} is not a real directory",
                cur.display()
            )));
        }
    }

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock())
        .open(path)
        .map_err(|err| {
            HostdError::Config(format!(
                "failed to open folder target {} with O_NOFOLLOW: {err}",
                path.display()
            ))
        })?;

    let meta = dir_file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat folder target {}: {err}",
            path.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(HostdError::Config(format!(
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

#[cfg(unix)]
fn validate_folder_path_syntax(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(HostdError::Config(
            "folder target path must not be empty".to_owned(),
        ));
    }
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.contains(&0) {
        return Err(HostdError::Config(
            "folder target path must not contain NUL bytes".to_owned(),
        ));
    }
    if !path.is_absolute() {
        return Err(HostdError::Config(format!(
            "folder target {} must be an absolute path",
            path.display()
        )));
    }
    for seg in raw.split(|&b| b == b'/' || b == b'\\') {
        if seg == b"." || seg == b".." {
            return Err(HostdError::Config(format!(
                "folder target {} must not contain '.' or '..' traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}
