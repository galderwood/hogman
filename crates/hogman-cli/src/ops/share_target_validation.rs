//! Strict local `shares.json` schema, target validation (SSRF/D-92/symlink defense),
//! `0600` `O_NOFOLLOW` file I/O, and safe same-UID `SIGHUP` signaling for `hogman share`.
//!
//! Mirrors `hogman-hostd`'s `LocalSharesFile` JSON schema and `TargetValidationPolicy`
//! byte-for-byte with zero new dependencies and zero `unsafe` blocks (`#4395`, D-92).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use hogman_dag::{GameProtocol, ScopeSalt, SubPenId};

use crate::peer_uid::unmap_ip;

/// Current schema version for [`LocalSharesFile`] (matches `hogman-hostd`).
pub const LOCAL_SHARES_FILE_VERSION: u32 = 1;

/// Maximum allowed size of a local `shares.json` file (`256 KiB`).
pub const MAX_LOCAL_SHARES_FILE_BYTES: u64 = 256 * 1024;

/// Maximum allowed size of a local `hostd.pid` file (`64 bytes`).
pub const MAX_HOSTD_PID_FILE_BYTES: u64 = 64;

/// Minimum allowed target port for Direct-Only game port shares (V1 D-92: unprivileged only).
pub const GAME_PORT_MIN: u16 = 1024;

/// V1 D-92 denylist of sensitive administrative, file-sharing, remote-desktop, and database
/// ports that MUST NEVER be exposed as Direct-Only game shares (matches `hogman-hostd`).
pub const GAME_PORT_DENYLIST: &[u16] = &[
    22, 23, 25, 53, 80, 111, 135, 137, 138, 139, 161, 389, 443, 445, 636, 1433, 1521, 2049, 2375,
    2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017,
];

/// Returns `true` if `port` is forbidden for a Direct-Only game share (`< 1024` or denylisted).
#[inline]
pub fn is_denied_game_port(port: u16) -> bool {
    port < GAME_PORT_MIN || GAME_PORT_DENYLIST.contains(&port)
}

/// Mirror of `hogman_hostd::ssrf::IdentityHeaderConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIdentityHeaderConfig {
    #[serde(default)]
    pub enabled: bool,
}

/// Mirror of `hogman_hostd::config::SetCookieGuardMode`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalSetCookieGuardMode {
    #[default]
    Strip,
    Reject,
}

/// Mirror of `hogman_hostd::config::LocalShareKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalShareKind {
    Web,
    Folder,
    Game,
}

/// Mirror of `hogman_hostd::config::LocalSharesFile` (exact JSON schema parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSharesFile {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug: Option<String>,
    #[serde(default)]
    pub shares: Vec<LocalShareSpec>,
}

fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Mirror of `hogman_hostd::config::LocalShareSpec` (exact JSON schema parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalShareSpec {
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpen_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpen_id: Option<SubPenId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_salt: Option<ScopeSalt>,
    pub kind: LocalShareKind,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_ca_pem: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_cert_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_server_name: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub allow_directory_listing: bool,
    #[serde(default = "default_true")]
    pub download_only: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted_site: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_proto: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_addr: Option<String>,

    #[serde(default)]
    pub identity_headers: LocalIdentityHeaderConfig,
    #[serde(default)]
    pub set_cookie_guard: LocalSetCookieGuardMode,
}

impl LocalSharesFile {
    pub fn empty(pen_slug: Option<String>) -> Self {
        Self {
            version: LOCAL_SHARES_FILE_VERSION,
            pen_slug,
            shares: Vec::new(),
        }
    }

    pub fn upsert_share(&mut self, spec: LocalShareSpec) {
        if let Some(existing) = self
            .shares
            .iter_mut()
            .find(|s| s.slug == spec.slug && s.subpen_slug == spec.subpen_slug)
        {
            *existing = spec;
        } else {
            self.shares.push(spec);
        }
    }

    pub fn remove_share(&mut self, slug: &str, subpen_slug: Option<&str>) -> bool {
        let before = self.shares.len();
        self.shares
            .retain(|s| !(s.slug == slug && s.subpen_slug.as_deref() == subpen_slug));
        self.shares.len() != before
    }
}

/// Policy governing local share target validation (`#4395`, D-92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetValidationPolicy {
    pub allow_lan: bool,
    pub forbidden_self_ports: Vec<u16>,
    pub forbidden_self_addrs: Vec<SocketAddr>,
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

    pub fn with_forbidden_folder_roots(mut self, roots: impl IntoIterator<Item = PathBuf>) -> Self {
        for root in roots {
            if !root.as_os_str().is_empty() && !self.forbidden_folder_roots.contains(&root) {
                self.forbidden_folder_roots.push(root);
            }
        }
        self
    }
}

fn is_blocked_metadata_hostname(lower: &str) -> bool {
    matches!(
        lower,
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
    ) || lower.ends_with(".metadata.google.internal")
        || lower.ends_with(".metadata.goog")
}

fn is_unconditionally_blocked_v4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 0
        || v4.is_link_local()
        || v4 == Ipv4Addr::new(100, 100, 100, 200)
        || v4.is_multicast()
        || v4.is_broadcast()
        || octets[0] >= 240
}

fn is_unconditionally_blocked_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // AWS IPv6 IMDS fd00:ec2::/32
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return true;
    }
    // Tailscale ULA prefix fd7a:115c:a1e0::/48
    if segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0 {
        return true;
    }
    // Legacy IPv4-compatible ::a.b.c.d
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

fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match unmap_ip(ip) {
        IpAddr::V4(v4) => is_unconditionally_blocked_v4(v4),
        IpAddr::V6(v6) => is_unconditionally_blocked_v6(v6),
    }
}

fn is_private_lan_ip(ip: IpAddr) -> bool {
    let canonical = unmap_ip(ip);
    if is_unconditionally_blocked_ip(canonical) {
        return false;
    }
    match canonical {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Validates a target IP literal (loopback, RFC 1918, IPv6 ULA; unmapping `::ffff:*` first).
pub fn validate_target_ip(ip: IpAddr, policy: &TargetValidationPolicy) -> anyhow::Result<IpAddr> {
    let canonical = unmap_ip(ip);
    if is_unconditionally_blocked_ip(canonical) {
        bail!(
            "target IP {canonical} is unconditionally forbidden (link-local, cloud metadata, unspecified, multicast, or reserved)"
        );
    }
    if canonical.is_loopback() {
        return Ok(canonical);
    }
    if is_private_lan_ip(canonical) {
        if policy.allow_lan {
            return Ok(canonical);
        }
        bail!("target LAN IP {canonical} rejected by loopback-only policy");
    }
    bail!(
        "target IP {canonical} is not in the allowed local ranges (loopback, RFC1918, or IPv6 ULA)"
    );
}

fn check_forbidden_self_target(
    ip: Option<IpAddr>,
    is_loopback: bool,
    port: u16,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<()> {
    if port == 0 {
        bail!("target port must be in 1..=65535, got 0");
    }
    if policy
        .forbidden_self_addrs
        .iter()
        .any(|addr| addr.port() == port && unmap_ip(addr.ip()).is_unspecified())
    {
        bail!("target port {port} collides with hogman-hostd's own wildcard listener");
    }
    if is_loopback {
        if policy.forbidden_self_ports.contains(&port) {
            bail!(
                "target port {port} on loopback is forbidden because it matches hogman-hostd's own port"
            );
        }
        if policy
            .forbidden_self_addrs
            .iter()
            .any(|addr| addr.port() == port && unmap_ip(addr.ip()).is_loopback())
        {
            bail!("target port {port} on loopback collides with hogman-hostd's own listener");
        }
    }
    if let Some(target_ip) = ip.map(unmap_ip)
        && policy
            .forbidden_self_addrs
            .iter()
            .any(|addr| addr.port() == port && unmap_ip(addr.ip()) == target_ip)
    {
        bail!("target {target_ip}:{port} collides with hogman-hostd's own bound address");
    }
    Ok(())
}

/// Strictly validates a local Web share target URL (`http://` or `https://`).
pub fn validate_web_target(raw_url: &str, policy: &TargetValidationPolicy) -> anyhow::Result<Url> {
    if raw_url.is_empty()
        || raw_url != raw_url.trim()
        || raw_url.bytes().any(|b| b.is_ascii_control())
    {
        bail!(
            "web target URL must be non-empty and contain no surrounding whitespace or control characters"
        );
    }
    let url = Url::parse(raw_url)
        .map_err(|err| anyhow::anyhow!("invalid web target URL {raw_url:?}: {err}"))?;
    match url.scheme() {
        "http" | "https" => {}
        other => bail!("web target URL must use http:// or https:// scheme, got {other}://"),
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("web target URL must not embed username/password credentials");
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
            let norm = domain.trim_end_matches('.').to_ascii_lowercase();
            if is_blocked_metadata_hostname(&norm) || !domain.eq_ignore_ascii_case("localhost") {
                bail!(
                    "web target hostname {domain:?} is forbidden; only 'localhost' or an allowed local IP literal (loopback, RFC1918, IPv6 ULA) is permitted"
                );
            }
            (None, true)
        }
        None => bail!("web target URL missing host"),
    };
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow::anyhow!("web target URL missing valid port"))?;
    check_forbidden_self_target(canonical_ip, is_loopback, port, policy)?;
    Ok(url)
}

/// Strictly validates a Direct-Only Game share backend (`<ip>:<port>` or `localhost:<port>`),
/// D-92 port restrictions, and strict `tcp|udp|tcp_udp` protocol.
pub fn validate_game_target(
    proto: GameProtocol,
    backend_addr: &str,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<(GameProtocol, SocketAddr)> {
    if backend_addr.is_empty()
        || backend_addr
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        bail!(
            "game backend_addr must be non-empty and contain no whitespace or control characters"
        );
    }
    let (canonical_ip, port) = if let Ok(sock) = backend_addr.parse::<SocketAddr>() {
        validate_game_port(sock.port())?;
        let canonical_ip = validate_target_ip(sock.ip(), policy)?;
        (canonical_ip, sock.port())
    } else if let Some((host, port_str)) = backend_addr.split_once(':') {
        if port_str.contains(':') || !host.eq_ignore_ascii_case("localhost") {
            bail!(
                "game backend_addr {backend_addr:?} must be a valid local IP:port literal or localhost:<port>"
            );
        }
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            bail!("game backend_addr {backend_addr:?} has invalid port {port_str:?}");
        }
        let port: u16 = port_str.parse()?;
        validate_game_port(port)?;
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    } else {
        bail!("game backend_addr {backend_addr:?} must be <ip>:<port> or localhost:<port>");
    };
    check_forbidden_self_target(Some(canonical_ip), canonical_ip.is_loopback(), port, policy)?;
    Ok((proto, SocketAddr::new(canonical_ip, port)))
}

pub fn validate_game_port(port: u16) -> anyhow::Result<()> {
    if port == 0 {
        bail!("game target port must be non-zero ({GAME_PORT_MIN}..=65535)");
    }
    if is_denied_game_port(port) {
        if port < GAME_PORT_MIN {
            bail!("game target port {port} is privileged; must be in {GAME_PORT_MIN}..=65535");
        }
        bail!("game target port {port} is forbidden by the D-92 sensitive-service denylist");
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn is_allowed_os_compat_symlink(
    cur: &Path,
    parent_dir: &Path,
    lmeta: &std::fs::Metadata,
) -> anyhow::Result<bool> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if !matches!(
        cur.to_str(),
        Some("/tmp" | "/var" | "/var/run" | "/var/lock")
    ) {
        return Ok(false);
    }
    let pmeta = std::fs::symlink_metadata(parent_dir)?;
    let pmode = pmeta.permissions().mode() & 0o777;
    Ok(lmeta.uid() == 0 && pmeta.uid() == 0 && (pmode & 0o022) == 0)
}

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
fn check_no_dot_components(path: &Path, display_target: &Path) -> anyhow::Result<()> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp
            && seg.as_encoded_bytes().starts_with(b".")
        {
            bail!(
                "folder target {} contains forbidden dot-prefixed path component {:?}",
                display_target.display(),
                seg.to_string_lossy()
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_folder_path_policy(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> anyhow::Result<()> {
    if path.as_os_str().is_empty() {
        bail!("folder target path must not be empty");
    }
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.contains(&0) {
        bail!("folder target path must not contain NUL bytes");
    }
    if !path.is_absolute() {
        bail!("folder target {} must be an absolute path", path.display());
    }
    for seg in raw.split(|&b| b == b'/' || b == b'\\') {
        if seg == b"." || seg == b".." {
            bail!(
                "folder target {} must not contain '.' or '..' traversal components",
                path.display()
            );
        }
    }

    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            _ => bail!(
                "folder target {} contains forbidden path component",
                path.display()
            ),
        }
    }
    if !has_normal {
        bail!("folder target must not be the filesystem root '/'");
    }

    check_no_dot_components(path, path)?;
    let norm_root = normalize_path_for_policy(path);
    if norm_root == Path::new("/") {
        bail!("folder target must not be the filesystem root '/'");
    }
    check_no_dot_components(&norm_root, path)?;

    if let Some(home) = home_dir.filter(|h| !h.as_os_str().is_empty()) {
        let norm_home = normalize_path_for_policy(home);
        if norm_home != Path::new("/")
            && (norm_root == norm_home || norm_home.starts_with(&norm_root))
        {
            bail!(
                "folder target {} must not be or contain $HOME ({})",
                path.display(),
                home.display()
            );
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
                bail!(
                    "folder target {} overlaps forbidden system sensitive directory {raw_sens}",
                    path.display()
                );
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
            bail!(
                "folder target {} overlaps forbidden host/state directory {}",
                path.display(),
                forb.display()
            );
        }
    }

    Ok(())
}

/// Strictly validates a static folder share target path (absolute, no `.`/`..`/NUL or
/// dot-prefixed components, not `$HOME`/ancestor, not overlapping system sensitive directories
/// or `policy.forbidden_folder_roots`, zero symlinks along path or root dir except trusted
/// root-owned OS compat prefixes for ancestors, and `O_NOFOLLOW | O_NONBLOCK` `fstat`
/// directory check on Unix). Fails closed on non-Unix platforms.
pub fn validate_folder_target(
    path: &Path,
    policy: &TargetValidationPolicy,
) -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        validate_folder_target_with_home(path, policy, home.as_deref())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, policy);
        bail!(
            "folder shares are not yet supported on non-Unix platforms (pending native reparse-point confinement)"
        );
    }
}

#[cfg(unix)]
pub(crate) fn validate_folder_target_with_home(
    path: &Path,
    policy: &TargetValidationPolicy,
    home_dir: Option<&Path>,
) -> anyhow::Result<PathBuf> {
    use std::os::unix::fs::OpenOptionsExt;

    check_folder_path_policy(path, policy, home_dir)?;

    let mut normal_segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) => normal_segments.push(seg),
            _ => bail!(
                "folder target {} contains forbidden path component",
                path.display()
            ),
        }
    }
    if normal_segments.is_empty() {
        bail!("folder target must not be the filesystem root '/'");
    }

    let mut cur = PathBuf::from("/");
    for (idx, seg) in normal_segments.iter().enumerate() {
        let parent_dir = cur.clone();
        cur.push(seg);
        let is_final = idx + 1 == normal_segments.len();
        let lmeta = std::fs::symlink_metadata(&cur)?;
        if lmeta.file_type().is_symlink() {
            if !is_final && is_allowed_os_compat_symlink(&cur, &parent_dir, &lmeta)? {
                if !std::fs::metadata(&cur)?.is_dir() {
                    bail!(
                        "folder target ancestor {} is not a directory",
                        cur.display()
                    );
                }
                continue;
            }
            bail!(
                "folder target {} traverses forbidden symlink component {}",
                path.display(),
                cur.display()
            );
        }
        if !lmeta.is_dir() {
            bail!(
                "folder target component {} is not a real directory",
                cur.display()
            );
        }
    }

    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow() | crate::state::unix_o_nonblock())
        .open(path)?;
    if !dir_file.metadata()?.is_dir() {
        bail!("folder target {} is not a directory", path.display());
    }

    if let Ok(canon) = std::fs::canonicalize(path) {
        check_folder_path_policy(&canon, policy, home_dir)?;
    }

    Ok(path.to_path_buf())
}
