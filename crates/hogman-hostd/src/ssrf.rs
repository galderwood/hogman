//! Local-only upstream SSRF, DNS-rebinding dial guards, and inbound
//! `X-Hogman-*` / trusted-proxy auth header sanitization.
//!
//! Pure IP/hostname classifiers and [`UpstreamPolicy`] live in
//! [`hogman_net::target_validation`] and are re-exported here; this module provides
//! `HostdError`-typed wrappers, async DNS-validated TCP dialing, and ingress HTTP
//! header sanitization.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use hogman_dag::Ed25519PublicKey;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

pub use hogman_net::target_validation::{
    UpstreamPolicy, is_blocked_metadata_hostname, is_private_lan_ip, is_unconditionally_blocked_ip,
    unmap_ip,
};

use crate::{HostdError, Result};

/// Default timeout when resolving and dialing an upstream TCP target.
pub const DEFAULT_UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum symlink hops followed when checking Unix socket targets against forbidden prefixes.
const MAX_UNIX_PREFIX_SYMLINK_HOPS: usize = 16;

/// Built-in privileged/system Unix domain socket prefixes unconditionally forbidden
/// as upstream targets (expanded across symlinks alongside dynamic `/run/user/<uid>/...`
/// and `$SSH_AUTH_SOCK` checks).
pub const FORBIDDEN_SYSTEM_UNIX_PREFIXES: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/run/containerd",
    "/var/run/containerd",
    "/run/podman",
    "/run/systemd",
    "/var/run/dbus",
    "/run/dbus",
];

/// RAII guard that removes a dynamically registered local Unix socket path from
/// [`DialGuard`]'s `forbidden_unix_paths` set on drop (`RT-5` loop prevention).
#[derive(Debug)]
pub struct ForbiddenUnixPathGuard {
    paths: Arc<RwLock<HashMap<PathBuf, usize>>>,
    keys: Vec<PathBuf>,
}

impl Drop for ForbiddenUnixPathGuard {
    fn drop(&mut self) {
        let mut guard = match self.paths.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for key in self.keys.drain(..) {
            if let Some(count) = guard.get_mut(&key) {
                if *count <= 1 {
                    guard.remove(&key);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

/// Live dial-time SSRF and local-pivot guard shared between embedded/standalone hosting
/// components and live daemon listeners.
///
/// Enforces:
/// - Dynamic `forbidden_self_ports`: loopback TCP/UDP ports owned by local daemon listeners
///   (e.g. `BlindConnectProxy`, daemon/TUI IPC, `hostd` endpoints, persistent/ephemeral dials)
///   are rejected at dial time even if bound AFTER a share or stream listener was registered.
/// - `forbidden_unix_prefixes`: filesystem directory prefixes (e.g. daemon `<state_dir>`)
///   that `UpstreamTarget::UnixSocket` / `StreamTarget::UnixSocket` targets must never resolve
///   into (lexically, canonically, or through parent/leaf symlinks).
/// - Dynamic `forbidden_unix_paths`: exact Unix socket paths owned by active or persisted
///   local `hogman dial --bind /path.sock` listeners (`RT-5`), checked across lexical,
///   symlink-expanded, and canonicalized-ancestor + filename variants so forwarding loops
///   (Peer A -> Host B `listen` -> Host B `dial` UDS -> Peer C) fail closed.
/// - Loopback target pinning: non-loopback shares can never DNS-rebind to any loopback IP,
///   and loopback shares can only dial their exact configured port.
#[derive(Debug, Clone, Default)]
pub struct DialGuard {
    forbidden_self_ports: Arc<RwLock<HashSet<u16>>>,
    forbidden_unix_prefixes: Arc<Vec<PathBuf>>,
    forbidden_unix_paths: Arc<RwLock<HashMap<PathBuf, usize>>>,
}

impl DialGuard {
    /// Creates an empty [`DialGuard`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DialGuard`] backed by a caller-owned shared `forbidden_self_ports` set
    /// so listener bind/unbind events take effect immediately on the next dial.
    pub fn with_shared_ports(forbidden_self_ports: Arc<RwLock<HashSet<u16>>>) -> Self {
        Self {
            forbidden_self_ports,
            forbidden_unix_prefixes: Arc::new(Vec::new()),
            forbidden_unix_paths: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Configures filesystem directory prefixes forbidden for `UpstreamTarget::UnixSocket`
    /// targets (e.g. the daemon state directory containing `daemon.sock`).
    pub fn with_forbidden_unix_prefixes(mut self, prefixes: Vec<PathBuf>) -> Self {
        let filtered: Vec<PathBuf> = prefixes
            .into_iter()
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        self.forbidden_unix_prefixes = Arc::new(filtered);
        self
    }

    /// Returns a clone of the shared live `forbidden_self_ports` handle.
    pub fn forbidden_ports_handle(&self) -> Arc<RwLock<HashSet<u16>>> {
        Arc::clone(&self.forbidden_self_ports)
    }

    /// Returns the configured forbidden Unix socket directory prefixes.
    pub fn forbidden_unix_prefixes(&self) -> &[PathBuf] {
        &self.forbidden_unix_prefixes
    }

    /// Dynamically registers a local Unix socket path (e.g. a persisted or ephemeral
    /// `hogman dial --bind /path.sock` listener) as forbidden for outbound host dials,
    /// recording both the lexical path and canonicalized-parent/ancestor + filename variants
    /// so OS symlinks (`/tmp` vs `/private/tmp`, `/var/run` vs `/private/var/run`) cannot
    /// bypass the loop check (`RT-5`).
    ///
    /// The returned [`ForbiddenUnixPathGuard`] automatically unregisters the path on drop.
    pub fn register_forbidden_unix_path(&self, path: PathBuf) -> ForbiddenUnixPathGuard {
        let keys = canonical_unix_path_keys(&path);
        if !keys.is_empty() {
            let mut guard = match self.forbidden_unix_paths.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            for key in &keys {
                let entry = guard.entry(key.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
        ForbiddenUnixPathGuard {
            paths: Arc::clone(&self.forbidden_unix_paths),
            keys,
        }
    }

    /// Atomically checks that `path` (and its canonicalized parent/ancestor aliases) is NOT
    /// already claimed in `forbidden_unix_paths` and registers it, returning an RAII
    /// [`ForbiddenUnixPathGuard`] or failing closed with [`HostdError::Ssrf`] on collision.
    ///
    /// Used by `DialSupervisor` and ephemeral `dial --bind /path.sock` to enforce cross-pen
    /// duplicate Unix bind rejection AND pre-bind `DialGuard` registration atomically (`RT-5`).
    pub fn try_register_forbidden_unix_path(&self, path: PathBuf) -> Result<ForbiddenUnixPathGuard> {
        if path.as_os_str().is_empty() {
            return Err(HostdError::Ssrf(
                "Unix socket path must not be empty".to_owned(),
            ));
        }
        let keys = canonical_unix_path_keys(&path);
        if keys.is_empty() {
            return Err(HostdError::Ssrf(format!(
                "invalid Unix socket path '{}'",
                path.display()
            )));
        }
        let mut guard = self.forbidden_unix_paths.write().map_err(|_| {
            HostdError::Ssrf("DialGuard forbidden_unix_paths lock poisoned".to_owned())
        })?;
        if keys.iter().any(|k| guard.contains_key(k)) {
            return Err(HostdError::Ssrf(format!(
                "Unix socket path '{}' is already claimed by an active or persisted local dial",
                path.display()
            )));
        }
        for key in &keys {
            guard.insert(key.clone(), 1);
        }
        Ok(ForbiddenUnixPathGuard {
            paths: Arc::clone(&self.forbidden_unix_paths),
            keys,
        })
    }

    /// Returns `true` iff `path` (checked across exact lexical path, symlink expansion, and
    /// canonicalized parent/ancestor + filename variants) is currently registered in
    /// `forbidden_unix_paths`.
    ///
    /// Fails closed (returns `true`) if `path` is empty, symlink expansion errors, or the
    /// internal lock is poisoned.
    pub fn is_forbidden_unix_path(&self, path: &Path) -> bool {
        if path.as_os_str().is_empty() {
            return true;
        }
        let Ok(expanded) = expand_path_candidates(path) else {
            return true;
        };
        let mut candidates = canonical_unix_path_keys(path);
        for cand in expanded {
            if !candidates.contains(&cand) {
                candidates.push(cand);
            }
        }
        let Ok(guard) = self.forbidden_unix_paths.read() else {
            return true;
        };
        if guard.is_empty() {
            return false;
        }
        candidates.iter().any(|c| guard.contains_key(c))
    }

    /// Returns a sorted snapshot of currently registered forbidden Unix socket path keys.
    pub fn snapshot_forbidden_unix_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = match self.forbidden_unix_paths.read() {
            Ok(guard) => guard.keys().cloned().collect(),
            Err(poisoned) => poisoned.into_inner().keys().cloned().collect(),
        };
        paths.sort();
        paths
    }

    /// Returns a sorted snapshot of currently forbidden loopback self-ports.
    pub fn snapshot_forbidden_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = match self.forbidden_self_ports.read() {
            Ok(guard) => guard.iter().copied().collect(),
            Err(poisoned) => poisoned.into_inner().iter().copied().collect(),
        };
        ports.sort_unstable();
        ports
    }

    /// Builds an isolated snapshot clone of this [`DialGuard`] excluding `ports_to_exclude`
    /// and decrementing dynamic Unix socket refcounts for `unix_paths_to_subtract` by 1
    /// (removing a path key only when its refcount reaches 0).
    ///
    /// Used by `hogman daemon` `ValidatePenConfig` / `ReloadPenConfig` to validate a
    /// candidate pen's dials, listeners, and shares against all OTHER pens' persistent dials
    /// and all live ephemeral binds without mutating the live `DialGuard`.
    pub fn snapshot_excluding(
        &self,
        ports_to_exclude: &HashSet<u16>,
        unix_paths_to_subtract: &[PathBuf],
    ) -> Self {
        let mut ports = match self.forbidden_self_ports.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        for port in ports_to_exclude {
            ports.remove(port);
        }

        let mut unix_paths = match self.forbidden_unix_paths.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        for path in unix_paths_to_subtract {
            for key in canonical_unix_path_keys(path) {
                if let Some(count) = unix_paths.get_mut(&key) {
                    if *count <= 1 {
                        unix_paths.remove(&key);
                    } else {
                        *count -= 1;
                    }
                }
            }
        }

        Self {
            forbidden_self_ports: Arc::new(RwLock::new(ports)),
            forbidden_unix_prefixes: Arc::clone(&self.forbidden_unix_prefixes),
            forbidden_unix_paths: Arc::new(RwLock::new(unix_paths)),
        }
    }

    /// Dynamically adds a live local listener port to the forbidden loopback port set.
    pub fn add_forbidden_port(&self, port: u16) {
        if port == 0 {
            return;
        }
        let mut guard = match self.forbidden_self_ports.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(port);
    }

    /// Dynamically removes a closed local listener port from the forbidden loopback port set.
    pub fn remove_forbidden_port(&self, port: u16) {
        let mut guard = match self.forbidden_self_ports.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&port);
    }

    /// Returns `true` if `port` is forbidden for loopback upstream dials.
    ///
    /// Fails closed (returns `true`) for port `0` or if the internal lock is poisoned.
    pub fn is_forbidden_loopback_port(&self, port: u16) -> bool {
        if port == 0 {
            return true;
        }
        match self.forbidden_self_ports.read() {
            Ok(guard) => guard.contains(&port),
            Err(_) => true,
        }
    }

    /// Rejects any `UpstreamTarget::UnixSocket` or `StreamTarget::UnixSocket` path that
    /// equals or falls inside:
    /// - built-in [`FORBIDDEN_SYSTEM_UNIX_PREFIXES`] (Docker, containerd, Podman, systemd, D-Bus)
    /// - dynamic per-user system sockets (`/run/user/<digits>/{systemd,bus,gnupg}`)
    /// - `$SSH_AUTH_SOCK` (when set and non-empty in the process environment)
    /// - any caller-configured `forbidden_unix_prefixes` (e.g. daemon `<state_dir>`)
    /// - any dynamically registered local dial socket in `forbidden_unix_paths` (`RT-5`)
    ///
    /// Every check runs across lexical, canonical, and symlink-expanded candidates so
    /// symlink tricks cannot bypass any prefix or path.
    pub fn check_unix_socket_path(&self, path: &Path) -> Result<()> {
        let ssh_auth_sock = std::env::var_os("SSH_AUTH_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        self.check_unix_socket_path_inner(path, ssh_auth_sock.as_deref(), true)
    }

    /// Validates `path` against all static Unix socket rules (built-in system prefixes,
    /// `/run/user/<uid>/{systemd,bus,gnupg}`, `$SSH_AUTH_SOCK`, and `forbidden_unix_prefixes`),
    /// WITHOUT checking dynamic `forbidden_unix_paths`.
    ///
    /// Intended strictly for local `hogman dial --bind /path.sock` listeners that have already
    /// exclusively reserved `path` via [`Self::try_register_forbidden_unix_path`] before binding.
    pub fn check_unix_socket_path_static(&self, path: &Path) -> Result<()> {
        let ssh_auth_sock = std::env::var_os("SSH_AUTH_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        self.check_unix_socket_path_inner(path, ssh_auth_sock.as_deref(), false)
    }

    /// Evaluates [`Self::check_unix_socket_path`] with an explicit optional `ssh_auth_sock`
    /// override (enables deterministic unit tests without mutating process environment).
    #[cfg(test)]
    pub(crate) fn check_unix_socket_path_with_ssh_auth_sock(
        &self,
        path: &Path,
        ssh_auth_sock: Option<&Path>,
    ) -> Result<()> {
        self.check_unix_socket_path_inner(path, ssh_auth_sock, true)
    }

    fn check_unix_socket_path_inner(
        &self,
        path: &Path,
        ssh_auth_sock: Option<&Path>,
        check_dynamic_paths: bool,
    ) -> Result<()> {
        if path.as_os_str().is_empty() {
            return Err(HostdError::Ssrf(
                "Unix socket upstream path must not be empty".to_owned(),
            ));
        }

        let path_candidates = expand_path_candidates(path)?;

        // 1. Unconditional built-in privileged system Unix socket prefixes.
        for raw_prefix in FORBIDDEN_SYSTEM_UNIX_PREFIXES {
            let prefix = Path::new(raw_prefix);
            let prefix_candidates = expand_prefix_candidates_best_effort(prefix);
            for cand in &path_candidates {
                for pfx in &prefix_candidates {
                    if !pfx.as_os_str().is_empty() && cand.starts_with(pfx) {
                        return Err(HostdError::Ssrf(format!(
                            "Unix socket upstream path '{}' matches forbidden system socket prefix '{raw_prefix}'",
                            path.display()
                        )));
                    }
                }
            }
        }

        // 2. Dynamic per-user system sockets: /run/user/<digits>/{systemd,bus,gnupg}.
        for cand in &path_candidates {
            if is_forbidden_run_user_socket_path(cand) {
                return Err(HostdError::Ssrf(format!(
                    "Unix socket upstream path '{}' matches forbidden per-user system socket directory",
                    path.display()
                )));
            }
        }

        // 3. Active SSH agent socket ($SSH_AUTH_SOCK), when set and non-empty.
        if let Some(ssh_sock) = ssh_auth_sock
            && !ssh_sock.as_os_str().is_empty()
        {
            let ssh_candidates = expand_prefix_candidates_best_effort(ssh_sock);
            for cand in &path_candidates {
                for pfx in &ssh_candidates {
                    if !pfx.as_os_str().is_empty() && cand.starts_with(pfx) {
                        return Err(HostdError::Ssrf(format!(
                            "Unix socket upstream path '{}' matches forbidden SSH_AUTH_SOCK",
                            path.display()
                        )));
                    }
                }
            }
        }

        // 4. Caller-configured forbidden Unix socket prefixes (e.g. daemon <state_dir>).
        for prefix in self.forbidden_unix_prefixes.iter() {
            if prefix.as_os_str().is_empty() {
                continue;
            }
            let prefix_candidates = expand_path_candidates(prefix)?;
            for cand in &path_candidates {
                for pfx in &prefix_candidates {
                    if !pfx.as_os_str().is_empty() && cand.starts_with(pfx) {
                        return Err(HostdError::Ssrf(format!(
                            "Unix socket upstream path '{}' is inside forbidden local state prefix '{}'",
                            path.display(),
                            prefix.display()
                        )));
                    }
                }
            }
        }

        // 5. Dynamic active/persisted local dial Unix socket paths (`RT-5` loop prevention).
        if check_dynamic_paths {
            let dynamic_guard = self.forbidden_unix_paths.read().map_err(|_| {
                HostdError::Ssrf("DialGuard forbidden_unix_paths lock poisoned".to_owned())
            })?;
            if !dynamic_guard.is_empty() {
                let mut check_keys = canonical_unix_path_keys(path);
                for cand in &path_candidates {
                    if !check_keys.contains(cand) {
                        check_keys.push(cand.clone());
                    }
                }
                if check_keys.iter().any(|k| dynamic_guard.contains_key(k)) {
                    return Err(HostdError::Ssrf(format!(
                        "Unix socket upstream path '{}' targets an active or persisted local dial socket (forwarding loop forbidden)",
                        path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Validates a single-resolve list of `SocketAddr`s against `policy` and this
    /// [`DialGuard`], enforcing loopback target pinning and live `forbidden_self_ports`.
    ///
    /// - `expected_loopback_port == None`: the share was NOT configured as a loopback
    ///   target, so ANY resolved loopback address is rejected with [`HostdError::Ssrf`].
    /// - `expected_loopback_port == Some(port)`: the share was explicitly configured as
    ///   a loopback target on `port`; any resolved loopback address must match `port`
    ///   and must not appear in `forbidden_self_ports`.
    pub fn validate_dial_addrs(
        &self,
        host: &str,
        addrs: Vec<SocketAddr>,
        policy: &UpstreamPolicy,
        expected_loopback_port: Option<u16>,
    ) -> Result<Vec<SocketAddr>> {
        let validated = validate_resolved_addrs(host, addrs, policy)?;
        for addr in &validated {
            let canonical_ip = unmap_ip(addr.ip());
            if canonical_ip.is_loopback() {
                match expected_loopback_port {
                    None => {
                        return Err(HostdError::Ssrf(format!(
                            "upstream host '{host}' is not configured as loopback but resolved to loopback address {addr}"
                        )));
                    }
                    Some(expected_port) => {
                        if addr.port() != expected_port {
                            return Err(HostdError::Ssrf(format!(
                                "upstream loopback address {addr} port {} does not match configured port {expected_port}",
                                addr.port()
                            )));
                        }
                        if self.is_forbidden_loopback_port(addr.port()) {
                            return Err(HostdError::Ssrf(format!(
                                "upstream loopback port {} is a forbidden local daemon/proxy port",
                                addr.port()
                            )));
                        }
                    }
                }
            }
        }
        Ok(validated)
    }
}

/// Returns `true` iff unbracketed lowercase trimmed `host` is `"localhost"` or parses as
/// an [`IpAddr`] whose unmapped canonical IP is loopback (`127.0.0.0/8` or `::1`).
pub fn is_configured_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unbracketed
        .parse::<IpAddr>()
        .map(|ip| unmap_ip(ip).is_loopback())
        .unwrap_or(false)
}

fn canonicalize_deepest_existing_ancestor(abs_path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(abs_path) {
        return canon;
    }
    let mut cur = abs_path.to_path_buf();
    let mut tail: Vec<OsString> = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }
    let mut base = std::fs::canonicalize(&cur).unwrap_or(cur);
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    lexical_normalize_path(&base)
}

/// Computes the deterministic set of canonicalized and lexical path keys for a local Unix
/// socket path (covering exact path, canonicalized parent + filename, deepest-existing-ancestor
/// canonicalization for not-yet-created parent dirs, and symlink expansion).
fn canonical_unix_path_keys(path: &Path) -> Vec<PathBuf> {
    if path.as_os_str().is_empty() {
        return Vec::new();
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };

    let mut out = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !out.contains(&p) {
            out.push(p);
        }
    };

    let norm = lexical_normalize_path(&abs);
    push_unique(norm.clone());
    push_unique(canonicalize_deepest_existing_ancestor(&abs));
    push_unique(canonicalize_deepest_existing_ancestor(&norm));

    if let (Some(parent), Some(fname)) = (norm.parent(), norm.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        push_unique(canon_parent.join(fname));
    }
    if let Ok(expanded) = expand_path_candidates(&abs) {
        for cand in expanded {
            push_unique(cand);
        }
    }
    out
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

enum OwnedPathComponent {
    Prefix(OsString),
    RootDir,
    ParentDir,
    Normal(OsString),
}

fn owned_path_components(path: &Path) -> Vec<OwnedPathComponent> {
    let mut comps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => comps.push(OwnedPathComponent::Prefix(p.as_os_str().into())),
            Component::RootDir => comps.push(OwnedPathComponent::RootDir),
            Component::CurDir => {}
            Component::ParentDir => comps.push(OwnedPathComponent::ParentDir),
            Component::Normal(seg) => comps.push(OwnedPathComponent::Normal(seg.into())),
        }
    }
    comps
}

/// Expands `raw` into lexical and symlink-resolved candidate paths (handling both real and
/// dangling symlinks, `..` traversal across existing or nonexistent components, and OS
/// compat symlinks such as `/tmp -> /private/tmp`).
///
/// Fails closed with [`HostdError::Ssrf`] if symlink resolution exceeds
/// [`MAX_UNIX_PREFIX_SYMLINK_HOPS`], encounters a symlink cycle, or hits unreadable
/// symlink metadata.
fn expand_path_candidates(raw: &Path) -> Result<Vec<PathBuf>> {
    const MAX_COMPONENT_STEPS: usize = 4096;

    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(raw)
    } else {
        raw.to_path_buf()
    };

    let mut out = Vec::new();
    let push_unique = |list: &mut Vec<PathBuf>, p: PathBuf| {
        if !p.as_os_str().is_empty() && !list.contains(&p) {
            list.push(p);
        }
    };

    push_unique(&mut out, lexical_normalize_path(&abs));

    // Walk path components left-to-right expanding every existing symlink (including
    // dangling leaf/parent symlinks) and normalizing `..` on every step so both:
    // - real symlink dir + `..` (kernel semantics), and
    // - dangling symlink targeting `../nonexistent/../<forbidden>/daemon.sock`
    // canonicalize cleanly against forbidden prefixes.
    let mut queue: VecDeque<OwnedPathComponent> = owned_path_components(&abs).into();
    let mut resolved = PathBuf::new();
    let mut symlink_hops: usize = 0;
    let mut steps: usize = 0;

    while let Some(comp) = queue.pop_front() {
        steps += 1;
        if steps > MAX_COMPONENT_STEPS {
            return Err(HostdError::Ssrf(format!(
                "Unix socket path '{}' exceeded maximum path resolution steps",
                raw.display()
            )));
        }

        match comp {
            OwnedPathComponent::Prefix(p) => resolved.push(p),
            OwnedPathComponent::RootDir => resolved.push(Path::new("/")),
            OwnedPathComponent::ParentDir => {
                if !resolved.pop() && !resolved.has_root() {
                    resolved.push("..");
                }
            }
            OwnedPathComponent::Normal(seg) => {
                resolved.push(&seg);
                match std::fs::symlink_metadata(&resolved) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlink_hops += 1;
                        if symlink_hops > MAX_UNIX_PREFIX_SYMLINK_HOPS {
                            return Err(HostdError::Ssrf(format!(
                                "Unix socket path '{}' exceeded maximum symlink depth ({MAX_UNIX_PREFIX_SYMLINK_HOPS})",
                                raw.display()
                            )));
                        }
                        let target = std::fs::read_link(&resolved).map_err(|err| {
                            HostdError::Ssrf(format!(
                                "failed to read symlink '{}' while validating Unix socket path '{}': {err}",
                                resolved.display(),
                                raw.display()
                            ))
                        })?;
                        // Record the intermediate symlink path itself (and the remaining tail)
                        // so a symlink planted inside a forbidden prefix pointing outside is
                        // still caught.
                        let mut via_link = resolved.clone();
                        for rem in &queue {
                            match rem {
                                OwnedPathComponent::Prefix(p) => via_link.push(p),
                                OwnedPathComponent::RootDir => via_link.push(Path::new("/")),
                                OwnedPathComponent::ParentDir => via_link.push(".."),
                                OwnedPathComponent::Normal(s) => via_link.push(s),
                            }
                        }
                        push_unique(&mut out, lexical_normalize_path(&via_link));

                        if target.is_absolute() {
                            resolved.clear();
                        } else {
                            resolved.pop();
                        }
                        for target_comp in owned_path_components(&target).into_iter().rev() {
                            queue.push_front(target_comp);
                        }

                        // Record the normalized post-hop candidate as well.
                        let mut post_hop = resolved.clone();
                        for rem in &queue {
                            match rem {
                                OwnedPathComponent::Prefix(p) => post_hop.push(p),
                                OwnedPathComponent::RootDir => post_hop.push(Path::new("/")),
                                OwnedPathComponent::ParentDir => post_hop.push(".."),
                                OwnedPathComponent::Normal(s) => post_hop.push(s),
                            }
                        }
                        push_unique(&mut out, lexical_normalize_path(&post_hop));
                    }
                    Ok(_) => {}
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) => {}
                    Err(err) => {
                        return Err(HostdError::Ssrf(format!(
                            "failed to inspect path component '{}' for Unix socket '{}': {err}",
                            resolved.display(),
                            raw.display()
                        )));
                    }
                }
            }
        }
    }

    let final_norm = lexical_normalize_path(&resolved);
    push_unique(&mut out, final_norm);
    if let Ok(canon) = std::fs::canonicalize(&resolved) {
        push_unique(&mut out, canon);
    }
    Ok(out)
}

/// Expands a built-in system prefix or `$SSH_AUTH_SOCK` path across symlinks, falling back
/// to lexical normalization if an unreadable system path denies `lstat` so unrelated valid
/// sockets are never falsely blocked.
fn expand_prefix_candidates_best_effort(prefix: &Path) -> Vec<PathBuf> {
    match expand_path_candidates(prefix) {
        Ok(cands) if !cands.is_empty() => cands,
        _ => {
            let norm = lexical_normalize_path(prefix);
            if norm.as_os_str().is_empty() {
                Vec::new()
            } else {
                vec![norm]
            }
        }
    }
}

/// Returns `true` iff `cand` falls at or under `/run/user/<digits>/{systemd,bus,gnupg}`
/// (including `/var/run/user/...` and `/private/var/run/user/...` OS compatibility paths).
fn is_forbidden_run_user_socket_path(cand: &Path) -> bool {
    if !cand.has_root() {
        return false;
    }
    let segs: Vec<&str> = cand
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    let rest = if segs.len() >= 4 && segs[0] == "run" && segs[1] == "user" {
        &segs[2..]
    } else if segs.len() >= 5 && segs[0] == "var" && segs[1] == "run" && segs[2] == "user" {
        &segs[3..]
    } else if segs.len() >= 6
        && segs[0] == "private"
        && segs[1] == "var"
        && segs[2] == "run"
        && segs[3] == "user"
    {
        &segs[4..]
    } else {
        return false;
    };
    let uid_seg = rest[0];
    let sub_seg = rest[1];
    !uid_seg.is_empty()
        && uid_seg.bytes().all(|b| b.is_ascii_digit())
        && matches!(sub_seg, "systemd" | "bus" | "gnupg")
}

/// Scope of an authenticated share request used when injecting identity headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdentityScope {
    RootPen,
}

/// Opt-in configuration for injecting authenticated `X-Hogman-*` identity headers
/// toward trusted local upstreams (e.g. sealed `unix://` apps).
///
/// Regardless of `enabled`, inbound `X-Hogman-*` and `X_Hogman_*` headers are
/// ALWAYS stripped unconditionally on ingress.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityHeaderConfig {
    /// When `true`, injects `X-Hogman-Peer-Id`, `X-Hogman-Scope`, and `X-Hogman-Share`
    /// after stripping all caller-supplied `X-Hogman-*` / `X_Hogman_*` headers.
    #[serde(default)]
    pub enabled: bool,
}

/// Validates a target hostname string before DNS resolution, rejecting cloud
/// metadata hostnames and malformed values unconditionally.
pub fn validate_upstream_hostname(host: &str) -> Result<()> {
    Ok(hogman_net::target_validation::validate_upstream_hostname(
        host,
    )?)
}

/// Validates a resolved `IpAddr` against [`UpstreamPolicy`] immediately before dialing.
///
/// Returns the unmapped canonical `IpAddr` if allowed, or [`HostdError::Ssrf`] if denied.
pub fn validate_upstream_ip(ip: IpAddr, policy: &UpstreamPolicy) -> Result<IpAddr> {
    Ok(hogman_net::target_validation::validate_upstream_ip(
        ip, policy,
    )?)
}

/// Validates every resolved socket address from DNS (or literal parse) against
/// [`UpstreamPolicy`] before dialing. Fails closed if ANY returned address is forbidden
/// (defeating dual-answer DNS rebinding).
pub fn validate_resolved_addrs(
    host: &str,
    addrs: impl IntoIterator<Item = SocketAddr>,
    policy: &UpstreamPolicy,
) -> Result<Vec<SocketAddr>> {
    Ok(hogman_net::target_validation::validate_resolved_addrs(
        host, addrs, policy,
    )?)
}

/// Resolves `host:port` **once**, validates EVERY resolved IP against [`UpstreamPolicy`]
/// and `dial_guard` (enforcing loopback target pinning and live `forbidden_self_ports`),
/// and dials the validated `SocketAddr` directly (never re-resolving by hostname).
pub async fn resolve_and_dial_tcp_with_guard(
    host: &str,
    port: u16,
    policy: &UpstreamPolicy,
    timeout: Duration,
    dial_guard: &DialGuard,
    allow_loopback_target: bool,
) -> Result<(TcpStream, SocketAddr)> {
    validate_upstream_hostname(host)?;
    if port == 0 {
        return Err(HostdError::Ssrf(
            "upstream port must be non-zero".to_owned(),
        ));
    }

    let unbracketed = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim());

    let resolved: Vec<SocketAddr> = if let Ok(literal_ip) = unbracketed.parse::<IpAddr>() {
        vec![SocketAddr::new(literal_ip, port)]
    } else {
        let iter = tokio::time::timeout(timeout, tokio::net::lookup_host((unbracketed, port)))
            .await
            .map_err(|_| HostdError::Upstream(format!("DNS lookup timed out for '{host}'")))?
            .map_err(|err| {
                HostdError::Upstream(format!("DNS lookup failed for '{host}': {err}"))
            })?;
        iter.collect()
    };

    let expected_loopback_port = allow_loopback_target.then_some(port);
    let validated =
        dial_guard.validate_dial_addrs(host, resolved, policy, expected_loopback_port)?;

    let mut last_err: Option<String> = None;
    for sock_addr in validated {
        match tokio::time::timeout(timeout, TcpStream::connect(sock_addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok((stream, sock_addr));
            }
            Ok(Err(err)) => last_err = Some(err.to_string()),
            Err(_) => last_err = Some(format!("TCP connect to {sock_addr} timed out")),
        }
    }

    Err(HostdError::Upstream(format!(
        "failed to connect to validated upstream '{host}:{port}': {}",
        last_err.unwrap_or_else(|| "no reachable address".to_owned())
    )))
}

/// Resolves `host:port`, validates EVERY resolved IP against [`UpstreamPolicy`]
/// after DNS resolution, and dials the validated `SocketAddr` directly (never
/// re-resolving by hostname).
pub async fn resolve_and_dial_tcp(
    host: &str,
    port: u16,
    policy: &UpstreamPolicy,
    timeout: Duration,
) -> Result<(TcpStream, SocketAddr)> {
    resolve_and_dial_tcp_with_guard(
        host,
        port,
        policy,
        timeout,
        &DialGuard::default(),
        is_configured_loopback_host(host),
    )
    .await
}

/// Returns `true` if a header name belongs to the reserved `X-Hogman-*` / `X_Hogman_*`
/// namespace that must NEVER be accepted from untrusted inbound peers.
#[inline]
pub fn is_hogman_identity_header(name: &HeaderName) -> bool {
    let canonical = name.as_str().replace('_', "-");
    canonical == "x-hogman" || canonical.starts_with("x-hogman-")
}

/// Returns `true` if a header name is a trusted-proxy / auth-proxy header
/// (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`,
/// `CF-Connecting-IP`, `X-Original-URL`, `X-Rewrite-URL`, `Remote-User`, `X-Remote-User`,
/// `X-WEBAUTH-*`, and underscore variants) that must NEVER be forwarded from an
/// untrusted remote peer (`#4322 #7`, `#4324`).
#[inline]
pub fn is_untrusted_proxy_auth_header(name: &HeaderName) -> bool {
    let canonical = name.as_str().replace('_', "-");
    canonical == "forwarded"
        || canonical == "x-forwarded"
        || canonical.starts_with("x-forwarded-")
        || canonical == "x-real-ip"
        || canonical == "x-client-ip"
        || canonical == "true-client-ip"
        || canonical == "cf-connecting-ip"
        || canonical == "x-original-url"
        || canonical == "x-rewrite-url"
        || canonical == "remote-user"
        || canonical == "x-remote-user"
        || canonical == "x-webauth"
        || canonical.starts_with("x-webauth-")
}

/// Returns `true` if a header name must be stripped unconditionally on ingress
/// (both `X-Hogman-*` and trusted-proxy / auth-proxy headers).
#[inline]
pub fn is_untrusted_ingress_header(name: &HeaderName) -> bool {
    is_hogman_identity_header(name) || is_untrusted_proxy_auth_header(name)
}

/// Unconditionally strips all inbound `X-Hogman-*`, `X_Hogman_*`, and trusted-proxy /
/// auth-proxy headers (`X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `Remote-User`,
/// `X-Remote-User`, `X-WEBAUTH-*`, and underscore variants), and removes any matching
/// tokens from `Connection:` hop-by-hop header lists.
pub fn strip_untrusted_ingress_headers(headers: &mut HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| is_untrusted_ingress_header(name))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }

    // Also scrub any untrusted ingress header names listed inside `Connection:` tokens.
    let conn_vals: Vec<HeaderValue> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .cloned()
        .collect();
    if !conn_vals.is_empty() {
        let mut kept_tokens: Vec<String> = Vec::new();
        let mut modified = false;
        for val in &conn_vals {
            let Ok(s) = val.to_str() else {
                modified = true;
                continue;
            };
            for tok in s.split(',') {
                let trimmed = tok.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let is_untrusted = HeaderName::from_bytes(trimmed.as_bytes())
                    .map(|hn| is_untrusted_ingress_header(&hn))
                    .unwrap_or(false);
                if is_untrusted {
                    modified = true;
                } else {
                    kept_tokens.push(trimmed.to_owned());
                }
            }
        }
        if modified {
            headers.remove(http::header::CONNECTION);
            if !kept_tokens.is_empty()
                && let Ok(hv) = HeaderValue::from_str(&kept_tokens.join(", "))
            {
                headers.insert(http::header::CONNECTION, hv);
            }
        }
    }
}

/// Strips all inbound `X-Hogman-*` / `X_Hogman_*` and trusted-proxy / auth-proxy
/// headers unconditionally, and if `cfg.enabled` is `true`, injects cryptographically
/// authenticated peer identity headers.
///
/// When `peer_identity` is `Some(view)` and passes fail-closed validation (`view.is_valid()`),
/// injects BOTH `x-hogman-handle` and `x-hogman-member-id` (32-char lowercase hex) strictly
/// together; when `None` or invalid, omits both cleanly while preserving Layer-0 headers.
pub fn sanitize_and_inject_identity_headers(
    headers: &mut HeaderMap,
    peer_pubkey: &Ed25519PublicKey,
    scope: IdentityScope,
    share_fqdn: &str,
    cfg: &IdentityHeaderConfig,
    peer_identity: Option<&crate::acl::PeerIdentityView>,
) {
    strip_untrusted_ingress_headers(headers);

    if !cfg.enabled {
        return;
    }

    let peer_hex = hex::encode(peer_pubkey.as_bytes());
    if let Ok(val) = HeaderValue::from_str(&peer_hex) {
        headers.insert(HeaderName::from_static("x-hogman-peer-id"), val);
    }

    let scope_str = match scope {
        IdentityScope::RootPen => "root",
    };
    if let Ok(val) = HeaderValue::from_str(scope_str) {
        headers.insert(HeaderName::from_static("x-hogman-scope"), val);
    }

    if let Ok(val) = HeaderValue::from_str(share_fqdn) {
        headers.insert(HeaderName::from_static("x-hogman-share"), val);
    }

    if let Some(view) = peer_identity
        && view.is_valid()
        && let (Ok(handle_val), Ok(member_id_val)) = (
            HeaderValue::from_str(&view.handle),
            HeaderValue::from_str(&view.member_id_hex()),
        )
    {
        headers.insert(HeaderName::from_static("x-hogman-handle"), handle_val);
        headers.insert(HeaderName::from_static("x-hogman-member-id"), member_id_val);
    }
}

/// Injects trusted reverse-proxy origin headers (`X-Forwarded-Proto: https` and
/// `X-Forwarded-Host: <share_fqdn>`) for a Triple-Lock-verified `ALPN_WEB` route.
///
/// MUST ONLY be called AFTER [`strip_untrusted_ingress_headers`] (or
/// [`sanitize_and_inject_identity_headers`]) has unconditionally stripped all untrusted
/// client-supplied proxy headers (`X-Forwarded-*`, `X_Forwarded_*`, `Forwarded`,
/// `X-Real-IP`, etc.).
///
/// Security invariants:
/// - Injects ONLY `x-forwarded-proto: https` and `x-forwarded-host: <verified_fqdn>`.
/// - NEVER injects `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Port`, or `Forwarded`.
/// - Uses `HeaderMap::insert` so each header appears at most once with the verified value.
pub fn inject_trusted_forwarded_headers(headers: &mut HeaderMap, share_fqdn: &str) {
    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static("https"),
    );
    if let Ok(val) = HeaderValue::from_str(share_fqdn) {
        headers.insert(HeaderName::from_static("x-forwarded-host"), val);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_policy_json_defaults_and_ssrf_error_mapping() {
        // JSON deserialization with omitted fields defaults both flags to false.
        let deserialized: UpstreamPolicy = serde_json::from_str("{}").unwrap();
        assert!(!deserialized.allow_lan_upstreams);
        assert!(!deserialized.allow_public_upstreams);

        assert!(matches!(
            validate_upstream_ip("169.254.169.254".parse().unwrap(), &deserialized),
            Err(HostdError::Ssrf(_))
        ));
        assert!(matches!(
            validate_upstream_hostname("metadata.google.internal"),
            Err(HostdError::Ssrf(_))
        ));
    }

    #[test]
    fn strips_spoofed_hogman_headers_unconditionally() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_bytes(b"x-hogman-peer-id").unwrap(),
            HeaderValue::from_static("spoofed"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x_hogman_user").unwrap(),
            HeaderValue::from_static("spoofed-underscore"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x-hogman-role").unwrap(),
            HeaderValue::from_static("admin"),
        );
        headers.insert(
            HeaderName::from_bytes(b"x_hogman-mixed").unwrap(),
            HeaderValue::from_static("mixed"),
        );
        headers.insert(
            HeaderName::from_static("x-custom-app"),
            HeaderValue::from_static("keep-me"),
        );

        let peer = Ed25519PublicKey([0xAB; 32]);

        // Disabled identity injection: still strips every X-Hogman-* / X_Hogman_* header!
        let mut disabled_headers = headers.clone();
        sanitize_and_inject_identity_headers(
            &mut disabled_headers,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: false },
            None,
        );
        assert!(disabled_headers.get("x-hogman-peer-id").is_none());
        assert!(disabled_headers.get("x_hogman_user").is_none());
        assert!(disabled_headers.get("x-hogman-role").is_none());
        assert!(disabled_headers.get("x_hogman-mixed").is_none());
        assert!(disabled_headers.get("x-hogman-handle").is_none());
        assert!(disabled_headers.get("x-hogman-member-id").is_none());
        assert_eq!(disabled_headers.get("x-custom-app").unwrap(), "keep-me");

        // Enabled identity injection without PeerIdentityView: strips spoofed ones and sets only Layer-0 headers.
        sanitize_and_inject_identity_headers(
            &mut headers,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: true },
            None,
        );
        assert!(headers.get("x_hogman_user").is_none());
        assert!(headers.get("x-hogman-role").is_none());
        assert_eq!(
            headers.get("x-hogman-peer-id").unwrap(),
            hex::encode([0xAB; 32]).as_str()
        );
        assert_eq!(headers.get("x-hogman-scope").unwrap(), "root");
        assert_eq!(
            headers.get("x-hogman-share").unwrap(),
            "app--mypen.pens.example"
        );
        assert!(headers.get("x-hogman-handle").is_none());
        assert!(headers.get("x-hogman-member-id").is_none());
        assert_eq!(headers.get("x-custom-app").unwrap(), "keep-me");
    }

    #[test]
    fn injects_verified_handle_and_member_id_strictly_together_and_fails_closed() {
        let peer = Ed25519PublicKey([0x77; 32]);
        let mut base = HeaderMap::new();
        base.insert(
            HeaderName::from_static("x-hogman-handle"),
            HeaderValue::from_static("spoofed-admin"),
        );
        base.insert(
            HeaderName::from_bytes(b"x_hogman_handle").unwrap(),
            HeaderValue::from_static("spoofed-underscore"),
        );
        base.insert(
            HeaderName::from_static("x-hogman-member-id"),
            HeaderValue::from_static("ffffffffffffffffffffffffffffffff"),
        );
        base.insert(
            HeaderName::from_bytes(b"x_hogman_member_id").unwrap(),
            HeaderValue::from_static("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
        );
        base.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive, X-Hogman-Handle, X-Hogman-Member-Id"),
        );

        let valid_view = crate::acl::PeerIdentityView {
            handle: "alice_01".to_owned(),
            member_id: [0x42; 16],
        };

        // 1. Disabled identity_headers: strips spoofed headers and omits handle/member-id.
        let mut disabled = base.clone();
        sanitize_and_inject_identity_headers(
            &mut disabled,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: false },
            Some(&valid_view),
        );
        assert!(disabled.get("x-hogman-handle").is_none());
        assert!(disabled.get("x_hogman_handle").is_none());
        assert!(disabled.get("x-hogman-member-id").is_none());
        assert!(disabled.get("x_hogman_member_id").is_none());
        assert_eq!(disabled.get(http::header::CONNECTION).unwrap(), "keep-alive");

        // 2. Enabled + valid PeerIdentityView: overwrites spoofed values with verified handle + 32-hex member_id.
        let mut enabled = base.clone();
        sanitize_and_inject_identity_headers(
            &mut enabled,
            &peer,
            IdentityScope::RootPen,
            "app--mypen.pens.example",
            &IdentityHeaderConfig { enabled: true },
            Some(&valid_view),
        );
        assert_eq!(enabled.get("x-hogman-handle").unwrap(), "alice_01");
        assert_eq!(
            enabled.get("x-hogman-member-id").unwrap(),
            "42424242424242424242424242424242"
        );
        assert!(enabled.get("x_hogman_handle").is_none());
        assert!(enabled.get("x_hogman_member_id").is_none());

        // 3. Invalid handle or all-zero member_id: omits BOTH fail-closed while keeping Layer-0 headers.
        for invalid_view in [
            crate::acl::PeerIdentityView {
                handle: "Alice!".to_owned(),
                member_id: [0x42; 16],
            },
            crate::acl::PeerIdentityView {
                handle: "alice".to_owned(),
                member_id: [0u8; 16],
            },
        ] {
            let mut h = base.clone();
            sanitize_and_inject_identity_headers(
                &mut h,
                &peer,
                IdentityScope::RootPen,
                "app--mypen.pens.example",
                &IdentityHeaderConfig { enabled: true },
                Some(&invalid_view),
            );
            assert!(h.get("x-hogman-peer-id").is_some());
            assert!(h.get("x-hogman-handle").is_none());
            assert!(h.get("x-hogman-member-id").is_none());
        }
    }

    #[test]
    fn strips_trusted_proxy_auth_headers_unconditionally() {
        let mut headers = HeaderMap::new();
        let spoofed = [
            // Grafana auth proxy
            ("x-webauth-user", "admin"),
            ("x_webauth_user", "admin"),
            ("x-webauth-email", "admin@example.com"),
            // Home Assistant / reverse proxy client IP & host spoofing
            ("x-forwarded-for", "127.0.0.1"),
            ("x_forwarded_for", "127.0.0.1"),
            ("x-forwarded-host", "internal.local"),
            ("x_forwarded_host", "internal.local"),
            ("x-forwarded-proto", "https"),
            ("x_forwarded_proto", "https"),
            ("x-forwarded-port", "80"),
            ("x-forwarded-user", "admin"),
            ("x-forwarded-groups", "wheel,admins"),
            ("x-forwarded-email", "admin@example.com"),
            // Nextcloud / RFC 7239 Forwarded & X-Real-IP
            ("forwarded", "for=127.0.0.1;proto=https"),
            ("x-real-ip", "127.0.0.1"),
            ("x_real_ip", "127.0.0.1"),
            // CDN / load-balancer client IP & URL rewrite headers (#4324)
            ("x-client-ip", "127.0.0.1"),
            ("x_client_ip", "127.0.0.1"),
            ("true-client-ip", "127.0.0.1"),
            ("true_client_ip", "127.0.0.1"),
            ("cf-connecting-ip", "127.0.0.1"),
            ("cf_connecting_ip", "127.0.0.1"),
            ("x-original-url", "/admin"),
            ("x_original_url", "/admin"),
            ("x-rewrite-url", "/admin"),
            ("x_rewrite_url", "/admin"),
            // Standard Remote-User / X-Remote-User
            ("remote-user", "root"),
            ("remote_user", "root"),
            ("x-remote-user", "root"),
            ("x_remote_user", "root"),
        ];
        for (name, val) in spoofed {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(val),
            );
        }
        headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static(
                "keep-alive, X-Forwarded-For, X-WEBAUTH-USER, Remote-User, X-Client-IP, True-Client-IP, CF-Connecting-IP, X-Original-URL, X-Rewrite-URL",
            ),
        );
        headers.insert(
            HeaderName::from_static("x-app-safe"),
            HeaderValue::from_static("preserved"),
        );

        let peer = Ed25519PublicKey([0xCD; 32]);
        sanitize_and_inject_identity_headers(
            &mut headers,
            &peer,
            IdentityScope::RootPen,
            "grafana--mypen.pens.example",
            &IdentityHeaderConfig { enabled: false },
            None,
        );

        for (name, _) in spoofed {
            assert!(
                headers.get(name).is_none(),
                "trusted-proxy auth header '{name}' MUST be stripped on ingress"
            );
        }
        assert_eq!(
            headers.get(http::header::CONNECTION).unwrap(),
            "keep-alive",
            "Connection header must drop untrusted proxy-auth tokens"
        );
        assert_eq!(headers.get("x-app-safe").unwrap(), "preserved");
    }

    #[test]
    fn trusted_forwarded_headers_inject_only_proto_and_host_after_stripping_spoofed() {
        let mut base_headers = HeaderMap::new();
        // Append duplicate spoofed X-Forwarded-* and underscore variants plus Forwarded / X-Real-IP.
        base_headers.append(
            HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("evil-1.example"),
        );
        base_headers.append(
            HeaderName::from_static("x-forwarded-host"),
            HeaderValue::from_static("evil-2.example"),
        );
        base_headers.insert(
            HeaderName::from_bytes(b"x_forwarded_host").unwrap(),
            HeaderValue::from_static("evil-underscore"),
        );
        base_headers.append(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("http"),
        );
        base_headers.append(
            HeaderName::from_static("x-forwarded-proto"),
            HeaderValue::from_static("ftp"),
        );
        base_headers.insert(
            HeaderName::from_bytes(b"x_forwarded_proto").unwrap(),
            HeaderValue::from_static("http"),
        );
        base_headers.insert(
            HeaderName::from_static("forwarded"),
            HeaderValue::from_static("host=evil.example;proto=http;for=1.2.3.4"),
        );
        base_headers.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("1.2.3.4"),
        );
        base_headers.insert(
            HeaderName::from_static("x-real-ip"),
            HeaderValue::from_static("1.2.3.4"),
        );
        base_headers.insert(
            HeaderName::from_static("x-forwarded-port"),
            HeaderValue::from_static("80"),
        );
        base_headers.insert(
            http::header::CONNECTION,
            HeaderValue::from_static("keep-alive, X-Forwarded-Host, X-Forwarded-Proto, Forwarded"),
        );
        base_headers.insert(
            HeaderName::from_static("x-app-safe"),
            HeaderValue::from_static("keep-me"),
        );

        let peer = Ed25519PublicKey([0xEF; 32]);
        let verified_fqdn = "app--mypen.pens.example";

        // 1. forwarded_headers = true: strips ALL spoofed headers first, then injects ONLY
        //    exact single x-forwarded-proto: https and x-forwarded-host: <verified_fqdn>.
        let mut enabled = base_headers.clone();
        sanitize_and_inject_identity_headers(
            &mut enabled,
            &peer,
            IdentityScope::RootPen,
            verified_fqdn,
            &IdentityHeaderConfig { enabled: false },
            None,
        );
        inject_trusted_forwarded_headers(&mut enabled, verified_fqdn);

        let proto_vals: Vec<&str> = enabled
            .get_all("x-forwarded-proto")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(proto_vals, vec!["https"]);

        let host_vals: Vec<&str> = enabled
            .get_all("x-forwarded-host")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(host_vals, vec![verified_fqdn]);

        for forbidden in [
            "x_forwarded_host",
            "x_forwarded_proto",
            "forwarded",
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-port",
        ] {
            assert!(
                enabled.get(forbidden).is_none(),
                "header '{forbidden}' MUST NOT be forwarded or injected"
            );
        }
        assert_eq!(enabled.get(http::header::CONNECTION).unwrap(), "keep-alive");
        assert_eq!(enabled.get("x-app-safe").unwrap(), "keep-me");

        // 2. forwarded_headers = false: ZERO x-forwarded-* / forwarded / x-real-ip reach upstream.
        let mut disabled = base_headers;
        sanitize_and_inject_identity_headers(
            &mut disabled,
            &peer,
            IdentityScope::RootPen,
            verified_fqdn,
            &IdentityHeaderConfig { enabled: false },
            None,
        );
        for forbidden in [
            "x-forwarded-proto",
            "x-forwarded-host",
            "x_forwarded_host",
            "x_forwarded_proto",
            "forwarded",
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-port",
        ] {
            assert!(
                disabled.get(forbidden).is_none(),
                "header '{forbidden}' MUST NOT reach upstream when forwarded_headers = false"
            );
        }
        assert_eq!(disabled.get(http::header::CONNECTION).unwrap(), "keep-alive");
        assert_eq!(disabled.get("x-app-safe").unwrap(), "keep-me");
    }

    #[test]
    fn is_configured_loopback_host_classifies_loopback_and_non_loopback() {
        assert!(is_configured_loopback_host("localhost"));
        assert!(is_configured_loopback_host("LOCALHOST"));
        assert!(is_configured_loopback_host("  LocalHost "));
        assert!(is_configured_loopback_host("127.0.0.1"));
        assert!(is_configured_loopback_host("127.0.0.42"));
        assert!(is_configured_loopback_host("::1"));
        assert!(is_configured_loopback_host("[::1]"));
        assert!(is_configured_loopback_host("::ffff:127.0.0.1"));
        assert!(is_configured_loopback_host("[::ffff:127.0.0.1]"));

        assert!(!is_configured_loopback_host("192.168.1.10"));
        assert!(!is_configured_loopback_host("10.0.0.5"));
        assert!(!is_configured_loopback_host("service.internal"));
        assert!(!is_configured_loopback_host("sub.localhost"));
        assert!(!is_configured_loopback_host("0.0.0.0"));
    }

    #[test]
    fn dial_guard_blocks_non_loopback_dns_rebinding_and_enforces_dynamic_ports() {
        let shared_ports = Arc::new(RwLock::new(HashSet::new()));
        let guard = DialGuard::with_shared_ports(Arc::clone(&shared_ports));
        let lan_policy = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: false,
        };

        // Non-loopback share (expected_loopback_port = None) resolving to loopback MUST fail closed.
        for loopback_addr in [
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
            "[::1]:8080".parse::<SocketAddr>().unwrap(),
            "[::ffff:127.0.0.1]:8080".parse::<SocketAddr>().unwrap(),
        ] {
            assert!(
                matches!(
                    guard.validate_dial_addrs("rebind.lan", vec![loopback_addr], &lan_policy, None),
                    Err(HostdError::Ssrf(_))
                ),
                "non-loopback share must reject DNS rebinding to {loopback_addr}"
            );
        }

        // Dual-answer DNS containing both a LAN IP and a loopback IP must fail closed.
        assert!(matches!(
            guard.validate_dial_addrs(
                "dual.lan",
                vec![
                    "192.168.1.20:8080".parse().unwrap(),
                    "127.0.0.1:8080".parse().unwrap(),
                ],
                &lan_policy,
                None,
            ),
            Err(HostdError::Ssrf(_))
        ));

        // Loopback share pinned to port 8080 succeeds when 8080 is not forbidden.
        let addr_8080: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let ok = guard
            .validate_dial_addrs("127.0.0.1", vec![addr_8080], &lan_policy, Some(8080))
            .expect("allowed loopback target must pass");
        assert_eq!(ok, vec![addr_8080]);

        // Mismatched loopback port is rejected.
        assert!(matches!(
            guard.validate_dial_addrs("127.0.0.1", vec![addr_8080], &lan_policy, Some(9090)),
            Err(HostdError::Ssrf(_))
        ));

        // Dynamically adding 8080 to forbidden_self_ports rejects immediately.
        guard.add_forbidden_port(8080);
        assert!(guard.is_forbidden_loopback_port(8080));
        assert!(matches!(
            guard.validate_dial_addrs("127.0.0.1", vec![addr_8080], &lan_policy, Some(8080)),
            Err(HostdError::Ssrf(_))
        ));
        assert!(matches!(
            guard.validate_dial_addrs(
                "::ffff:127.0.0.1",
                vec!["[::ffff:127.0.0.1]:8080".parse().unwrap()],
                &lan_policy,
                Some(8080),
            ),
            Err(HostdError::Ssrf(_))
        ));

        // Removing 8080 restores dialing cleanly.
        guard.remove_forbidden_port(8080);
        assert!(!guard.is_forbidden_loopback_port(8080));
        assert!(
            guard
                .validate_dial_addrs("127.0.0.1", vec![addr_8080], &lan_policy, Some(8080))
                .is_ok()
        );
    }

    #[test]
    fn dial_guard_blocks_forbidden_unix_prefixes_including_symlinks() {
        let base =
            std::env::temp_dir().join(format!("hogman-dialguard-unix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        let sibling_dir = base.join("state-other");
        let app_dir = base.join("app");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::create_dir_all(&app_dir).unwrap();

        let guard = DialGuard::new().with_forbidden_unix_prefixes(vec![state_dir.clone()]);

        // Exact prefix and child paths inside state_dir are rejected.
        assert!(matches!(
            guard.check_unix_socket_path(&state_dir),
            Err(HostdError::Ssrf(_))
        ));
        assert!(matches!(
            guard.check_unix_socket_path(&state_dir.join("daemon.sock")),
            Err(HostdError::Ssrf(_))
        ));
        assert!(matches!(
            guard.check_unix_socket_path(&state_dir.join("nested/sub.sock")),
            Err(HostdError::Ssrf(_))
        ));

        // Lexical `..` traversal into state_dir is rejected.
        assert!(matches!(
            guard.check_unix_socket_path(&app_dir.join("../state/daemon.sock")),
            Err(HostdError::Ssrf(_))
        ));

        // Sibling directory sharing a string prefix (state-other) and unrelated app_dir pass.
        assert!(
            guard
                .check_unix_socket_path(&sibling_dir.join("app.sock"))
                .is_ok()
        );
        assert!(
            guard
                .check_unix_socket_path(&app_dir.join("app.sock"))
                .is_ok()
        );

        #[cfg(unix)]
        {
            // Parent symlink pointing into state_dir is rejected.
            let link_parent = base.join("link-to-state");
            std::os::unix::fs::symlink(&state_dir, &link_parent).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path(&link_parent.join("daemon.sock")),
                Err(HostdError::Ssrf(_))
            ));

            // Leaf dangling symlink pointing into state_dir/daemon.sock is rejected.
            let leaf_link = app_dir.join("sneaky.sock");
            std::os::unix::fs::symlink(state_dir.join("daemon.sock"), &leaf_link).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path(&leaf_link),
                Err(HostdError::Ssrf(_))
            ));

            // Dangling parent symlink pointing to a non-existent subdir inside state_dir is rejected.
            let dangling_parent = base.join("dangling-parent");
            std::os::unix::fs::symlink(state_dir.join("future-sub"), &dangling_parent).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path(&dangling_parent.join("daemon.sock")),
                Err(HostdError::Ssrf(_))
            ));

            // Dangling symlink with `..` targeting inside a canonical forbidden prefix is rejected.
            let canon_state = std::fs::canonicalize(&state_dir).unwrap();
            let canon_guard = DialGuard::new().with_forbidden_unix_prefixes(vec![canon_state]);
            let dotdot_link = app_dir.join("dotdot-sneaky.sock");
            std::os::unix::fs::symlink("../nonexistent/../state/daemon.sock", &dotdot_link)
                .unwrap();
            assert!(matches!(
                canon_guard.check_unix_socket_path(&dotdot_link),
                Err(HostdError::Ssrf(_))
            ));

            // Real symlink into state_dir/sub combined with `../daemon.sock` is also rejected.
            let state_sub = state_dir.join("sub");
            std::fs::create_dir_all(&state_sub).unwrap();
            let real_sub_link = app_dir.join("sub-link");
            std::os::unix::fs::symlink(&state_sub, &real_sub_link).unwrap();
            let escape_link = app_dir.join("escape.sock");
            std::os::unix::fs::symlink("sub-link/../daemon.sock", &escape_link).unwrap();
            assert!(matches!(
                canon_guard.check_unix_socket_path(&escape_link),
                Err(HostdError::Ssrf(_))
            ));

            // Dangling symlink chain exceeding MAX_UNIX_PREFIX_SYMLINK_HOPS (16) fails closed.
            let chain_dir = base.join("chain");
            std::fs::create_dir_all(&chain_dir).unwrap();
            for i in 0..=18 {
                let link_path = chain_dir.join(format!("hop-{i}"));
                let next_target = chain_dir.join(format!("hop-{}", i + 1));
                std::os::unix::fs::symlink(&next_target, &link_path).unwrap();
            }
            assert!(matches!(
                canon_guard.check_unix_socket_path(&chain_dir.join("hop-0")),
                Err(HostdError::Ssrf(_))
            ));

            // Symlink cycle fails closed with HostdError::Ssrf.
            let cyc_a = chain_dir.join("cycle-a");
            let cyc_b = chain_dir.join("cycle-b");
            std::os::unix::fs::symlink(&cyc_b, &cyc_a).unwrap();
            std::os::unix::fs::symlink(&cyc_a, &cyc_b).unwrap();
            assert!(matches!(
                canon_guard.check_unix_socket_path(&cyc_a),
                Err(HostdError::Ssrf(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dial_guard_unconditionally_blocks_system_unix_sockets_symlinks_and_ssh_auth_sock() {
        // Empty DialGuard (zero caller-configured prefixes) must STILL block all system prefixes!
        let guard = DialGuard::new();

        for blocked in [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "/run/containerd",
            "/run/containerd/containerd.sock",
            "/var/run/containerd/containerd.sock",
            "/run/podman/podman.sock",
            "/run/systemd/private",
            "/var/run/dbus/system_bus_socket",
            "/run/dbus/system_bus_socket",
            "/run/user/1000/systemd",
            "/run/user/1000/systemd/private",
            "/run/user/1000/bus",
            "/run/user/1000/gnupg",
            "/run/user/1000/gnupg/S.gpg-agent",
            "/var/run/user/501/bus",
            "/run/user/0/gnupg/S.gpg-agent.extra",
            "/tmp/../var/run/docker.sock",
            "/tmp/../run/user/1000/gnupg/S.gpg-agent",
        ] {
            assert!(
                matches!(
                    guard.check_unix_socket_path_with_ssh_auth_sock(Path::new(blocked), None),
                    Err(HostdError::Ssrf(_))
                ),
                "system Unix socket path {blocked:?} MUST be blocked"
            );
        }

        // Unrelated user app sockets in /run/user/<uid>/ remain allowed (not systemd/bus/gnupg).
        for allowed in [
            "/run/user/1000/hogman-ollama.sock",
            "/run/user/1000/myapp/app.sock",
            "/run/user/1000/systemd-custom.sock",
            "/run/user/1000/bus-custom.sock",
            "/run/user/notdigits/bus",
        ] {
            assert!(
                guard
                    .check_unix_socket_path_with_ssh_auth_sock(Path::new(allowed), None)
                    .is_ok(),
                "non-system user socket path {allowed:?} should be allowed"
            );
        }

        // SSH_AUTH_SOCK blocking (exact path + symlink escape).
        let base = std::env::temp_dir().join(format!(
            "hogman-dialguard-sys-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let app_dir = base.join("app");
        let agent_dir = base.join("ssh-agent");
        std::fs::create_dir_all(&app_dir).unwrap();
        std::fs::create_dir_all(&agent_dir).unwrap();
        let ssh_sock = agent_dir.join("agent.sock");

        assert!(matches!(
            guard.check_unix_socket_path_with_ssh_auth_sock(&ssh_sock, Some(&ssh_sock)),
            Err(HostdError::Ssrf(_))
        ));
        assert!(
            guard
                .check_unix_socket_path_with_ssh_auth_sock(
                    &app_dir.join("ok.sock"),
                    Some(&ssh_sock)
                )
                .is_ok()
        );

        #[cfg(unix)]
        {
            // Symlink escaping into /var/run/docker.sock
            let docker_link = app_dir.join("not-docker.sock");
            std::os::unix::fs::symlink("/var/run/docker.sock", &docker_link).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path_with_ssh_auth_sock(&docker_link, None),
                Err(HostdError::Ssrf(_))
            ));

            // Symlink escaping into /run/user/1000/gnupg/S.gpg-agent
            let gpg_link = app_dir.join("not-gpg.sock");
            std::os::unix::fs::symlink("/run/user/1000/gnupg/S.gpg-agent", &gpg_link).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path_with_ssh_auth_sock(&gpg_link, None),
                Err(HostdError::Ssrf(_))
            ));

            // Symlink escaping into $SSH_AUTH_SOCK
            let ssh_link = app_dir.join("not-ssh.sock");
            std::os::unix::fs::symlink(&ssh_sock, &ssh_link).unwrap();
            assert!(matches!(
                guard.check_unix_socket_path_with_ssh_auth_sock(&ssh_link, Some(&ssh_sock)),
                Err(HostdError::Ssrf(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dial_guard_dynamic_forbidden_unix_paths_block_loops_aliases_and_drop_cleanly() {
        let base = std::env::temp_dir().join(format!(
            "hogman-dialguard-dyn-uds-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_dir = base.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let sock_real = real_dir.join("tickets.sock");
        let guard = DialGuard::new();

        // Initially allowed.
        assert!(!guard.is_forbidden_unix_path(&sock_real));
        assert!(guard.check_unix_socket_path(&sock_real).is_ok());

        #[cfg(unix)]
        let alias_dir = {
            let link = base.join("alias");
            std::os::unix::fs::symlink(&real_dir, &link).unwrap();
            link
        };

        // Register via the real path -> both real path AND symlinked alias path are rejected!
        {
            let _uds_guard = guard
                .try_register_forbidden_unix_path(sock_real.clone())
                .expect("first claim succeeds");
            assert!(guard.is_forbidden_unix_path(&sock_real));
            assert!(matches!(
                guard.check_unix_socket_path(&sock_real),
                Err(HostdError::Ssrf(_))
            ));
            // Static check still allows the owning dial to validate system/state prefixes.
            assert!(guard.check_unix_socket_path_static(&sock_real).is_ok());
            // Second exclusive claim for the exact path fails closed.
            assert!(matches!(
                guard.try_register_forbidden_unix_path(sock_real.clone()),
                Err(HostdError::Ssrf(_))
            ));

            #[cfg(unix)]
            {
                let sock_alias = alias_dir.join("tickets.sock");
                assert!(
                    guard.is_forbidden_unix_path(&sock_alias),
                    "canonicalized parent symlink alias MUST match forbidden_unix_paths"
                );
                assert!(matches!(
                    guard.check_unix_socket_path(&sock_alias),
                    Err(HostdError::Ssrf(_))
                ));
                assert!(matches!(
                    guard.try_register_forbidden_unix_path(sock_alias),
                    Err(HostdError::Ssrf(_))
                ));

                // Leaf symlink pointing to sock_real is also caught by check_unix_socket_path.
                let leaf_link = base.join("sneaky-loop.sock");
                std::os::unix::fs::symlink(&sock_real, &leaf_link).unwrap();
                assert!(guard.is_forbidden_unix_path(&leaf_link));
                assert!(matches!(
                    guard.check_unix_socket_path(&leaf_link),
                    Err(HostdError::Ssrf(_))
                ));
            }

            // Unrelated sibling socket in the same directory remains allowed.
            let other = real_dir.join("other.sock");
            assert!(!guard.is_forbidden_unix_path(&other));
            assert!(guard.check_unix_socket_path(&other).is_ok());
        }

        // Dropping ForbiddenUnixPathGuard removes the dynamic entry cleanly.
        assert!(!guard.is_forbidden_unix_path(&sock_real));
        assert!(guard.check_unix_socket_path(&sock_real).is_ok());

        // Non-existent parent dir behind an existing symlink (like /tmp -> /private/tmp or
        // /var/run -> /private/var/run before tmpfs subdir creation) also matches across aliases.
        #[cfg(unix)]
        {
            let future_via_alias = alias_dir.join("future-subdir").join("api.sock");
            let future_via_real = real_dir.join("future-subdir").join("api.sock");
            let _g = guard.register_forbidden_unix_path(future_via_alias.clone());
            assert!(guard.is_forbidden_unix_path(&future_via_alias));
            assert!(guard.is_forbidden_unix_path(&future_via_real));
            assert!(matches!(
                guard.check_unix_socket_path(&future_via_real),
                Err(HostdError::Ssrf(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
    }
}
