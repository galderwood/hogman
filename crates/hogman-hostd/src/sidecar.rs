//! Zero-internet 3-container sealed sidecar (`hogman-sidecar` + `hogman-bridge`)
//! Unix-socket security, `SO_PEERCRED` verification, and CA bundle freshness loader.
//!
//! Security contracts (V1 parity + V2 Blueprint Section 4.3.3):
//! - Default sealed container UID/GID is `65532:65532` with `0700` socket directory
//!   and `0600` Unix domain socket (optional `0750`/`0660` shared-GID mode for direct
//!   Unix-socket applications).
//! - Ancestor directory walk + `O_NOFOLLOW` parent verification + non-symlink socket
//!   verification + kernel `SO_PEERCRED` (`LOCAL_PEERCRED` on BSD/macOS) peer UID/GID
//!   verification on BOTH bridge accept and sidecar connect.
//! - `bridge` mode (`network_mode: none`) binds atomically via a private staging dir
//!   and forwards strictly to a loopback IP literal (`127.0.0.1:<port>` or `[::1]:<port>`).
//! - Runtime `SSL_CERT_FILE` and optional `:ro` host CA bind-mount take precedence over
//!   baked `/etc/ssl/certs/ca-certificates.crt` and compiled-in `webpki-roots`, logging
//!   a clear warning if the baked CA bundle build timestamp is older than 12 months.

use std::fs::{self, File};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hogman_net::endpoint::CaRootMode;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::{HostdError, Result};

/// Default unprivileged numeric UID for sealed `FROM scratch` sidecar containers.
pub const SIDECAR_UID: u32 = 65532;

/// Default unprivileged numeric GID for sealed `FROM scratch` sidecar containers.
pub const SIDECAR_GID: u32 = 65532;

/// Default private socket parent directory mode (`rwx------`).
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Default private Unix socket file mode (`rw-------`).
pub const PRIVATE_SOCK_MODE: u32 = 0o600;

/// Optional shared-GID socket parent directory mode (`rwxr-x---`).
pub const SHARED_GID_DIR_MODE: u32 = 0o750;

/// Optional shared-GID Unix socket file mode (`rw-rw----`).
pub const SHARED_GID_SOCK_MODE: u32 = 0o660;

/// Default path of the baked Mozilla CA bundle inside the `FROM scratch` sidecar image.
pub const DEFAULT_BAKED_CA_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Companion file storing the Unix build timestamp (seconds) of the baked CA bundle.
pub const DEFAULT_BAKED_CA_TIMESTAMP_PATH: &str = "/etc/ssl/certs/ca-certificates.timestamp";

/// Staleness warning threshold for the baked CA bundle (12 months = 365 days).
pub const BAKED_CA_STALE_THRESHOLD_SECS: u64 = 365 * 24 * 60 * 60;

/// Default concurrent stream limit for `hogman-hostd bridge`.
pub const DEFAULT_BRIDGE_MAX_CONNS: usize = 256;

/// Platform-exact `O_NONBLOCK` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        0x0800
    }
}

/// Platform-exact `O_NOFOLLOW` flag value for Unix `OpenOptionsExt::custom_flags`.
#[cfg(unix)]
#[inline]
pub const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0x20000
    }
}

/// Filesystem permission mode for the sealed sidecar <-> bridge Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum UnixSocketAccessMode {
    /// Strict owner-only `0700` dir / `0600` socket (default 3-container topology).
    #[default]
    PrivateOwnerOnly,
    /// Shared-GID `0750` dir / `0660` socket for direct Unix-socket apps sharing a GID.
    SharedGid { gid: u32 },
}

impl UnixSocketAccessMode {
    /// Required parent directory permission bits.
    #[inline]
    pub const fn dir_mode(self) -> u32 {
        match self {
            Self::PrivateOwnerOnly => PRIVATE_DIR_MODE,
            Self::SharedGid { .. } => SHARED_GID_DIR_MODE,
        }
    }

    /// Required socket file permission bits.
    #[inline]
    pub const fn socket_mode(self) -> u32 {
        match self {
            Self::PrivateOwnerOnly => PRIVATE_SOCK_MODE,
            Self::SharedGid { .. } => SHARED_GID_SOCK_MODE,
        }
    }
}

/// Peer credential (`SO_PEERCRED` / `LOCAL_PEERCRED`) verification policy for Unix sockets.
///
/// Defaults strictly to [`Self::sealed_default`] (`expected_uid: Some(65532)`).
/// Leaving both `expected_uid` and `allowed_gid` as `None` fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixPeerCredPolicy {
    /// If `Some(uid)`, peer effective UID must match `uid` (unless `allowed_gid` matches).
    pub expected_uid: Option<u32>,
    /// Optional shared GID permitted when connecting in `0750`/`0660` direct-socket mode.
    pub allowed_gid: Option<u32>,
}

impl Default for UnixPeerCredPolicy {
    fn default() -> Self {
        Self::sealed_default()
    }
}

impl UnixPeerCredPolicy {
    /// Strict default policy for sealed containers (`UID 65532`).
    pub const fn sealed_default() -> Self {
        Self {
            expected_uid: Some(SIDECAR_UID),
            allowed_gid: None,
        }
    }

    /// Policy requiring exact UID match.
    pub const fn exact_uid(uid: u32) -> Self {
        Self {
            expected_uid: Some(uid),
            allowed_gid: None,
        }
    }

    /// Policy permitting either `expected_uid` or shared group `gid`.
    pub const fn shared_gid(expected_uid: Option<u32>, gid: u32) -> Self {
        Self {
            expected_uid,
            allowed_gid: Some(gid),
        }
    }

    /// Validates that at least one of `expected_uid` or `allowed_gid` is set (fail-closed).
    pub fn validate(&self) -> Result<()> {
        if self.expected_uid.is_none() && self.allowed_gid.is_none() {
            return Err(HostdError::Forbidden(
                "UnixPeerCredPolicy requires expected_uid and/or allowed_gid (fail-closed)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Evaluates whether a peer's `(uid, gid)` satisfies this policy.
    pub fn check(&self, peer_uid: u32, peer_gid: u32) -> Result<()> {
        match (self.expected_uid, self.allowed_gid) {
            (Some(want_uid), Some(want_gid)) => {
                if peer_uid == want_uid || peer_gid == want_gid {
                    Ok(())
                } else {
                    Err(HostdError::Forbidden(format!(
                        "SO_PEERCRED mismatch: peer uid={peer_uid} gid={peer_gid}, expected uid={want_uid} or gid={want_gid}"
                    )))
                }
            }
            (Some(want_uid), None) => {
                if peer_uid == want_uid {
                    Ok(())
                } else {
                    Err(HostdError::Forbidden(format!(
                        "SO_PEERCRED mismatch: peer uid={peer_uid}, expected uid={want_uid}"
                    )))
                }
            }
            (None, Some(want_gid)) => {
                if peer_gid == want_gid {
                    Ok(())
                } else {
                    Err(HostdError::Forbidden(format!(
                        "SO_PEERCRED mismatch: peer gid={peer_gid}, expected gid={want_gid}"
                    )))
                }
            }
            (None, None) => Err(HostdError::Forbidden(
                "SO_PEERCRED policy has neither expected_uid nor allowed_gid configured (fail-closed)"
                    .to_owned(),
            )),
        }
    }
}

/// Validates that `raw` is a clean absolute filesystem Unix socket path
/// (never an abstract Linux `@socket`, relative path, NUL, `..`, or directory).
pub fn validate_unix_socket_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(HostdError::Sidecar(format!(
            "invalid Unix socket path {raw:?}"
        )));
    }
    if raw.starts_with('@') {
        return Err(HostdError::Sidecar(format!(
            "abstract Unix sockets ({raw:?}) are forbidden; use a filesystem path"
        )));
    }
    if !raw.starts_with('/') {
        return Err(HostdError::Sidecar(format!(
            "Unix socket path {raw:?} must be absolute"
        )));
    }
    if raw.ends_with('/') {
        return Err(HostdError::Sidecar(format!(
            "Unix socket path {raw:?} must name a socket file, not a directory"
        )));
    }
    for seg in raw.split('/') {
        if seg == ".." {
            return Err(HostdError::Sidecar(format!(
                "Unix socket path {raw:?} must not contain '..'"
            )));
        }
    }

    let path = PathBuf::from(raw);
    if path.parent().is_none() || path == Path::new("/") {
        return Err(HostdError::Sidecar(format!(
            "Unix socket path {raw:?} must have a parent directory"
        )));
    }
    Ok(path)
}

/// Validates that `addr` is strictly a loopback TCP literal (`127.0.0.1:<port>` or `[::1]:<port>`).
pub fn validate_loopback_tcp_target(addr: &str) -> Result<SocketAddr> {
    let sock: SocketAddr = addr.parse().map_err(|err| {
        HostdError::Sidecar(format!(
            "invalid --forward-tcp address {addr:?} (expected 127.0.0.1:<port> or [::1]:<port>): {err}"
        ))
    })?;
    if sock.port() == 0 {
        return Err(HostdError::Sidecar(format!(
            "--forward-tcp port must be 1..=65535, got {addr:?}"
        )));
    }
    let ip = crate::ssrf::unmap_ip(sock.ip());
    if !ip.is_loopback() {
        return Err(HostdError::Sidecar(format!(
            "--forward-tcp {addr:?} must be a loopback IP literal (127.0.0.1 or [::1])"
        )));
    }
    match ip {
        IpAddr::V4(_) | IpAddr::V6(_) => Ok(SocketAddr::new(ip, sock.port())),
    }
}

#[cfg(unix)]
fn is_allowed_os_compat_symlink(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/tmp" | "/var" | "/var/run" | "/var/lock")
    )
}

/// Walks every ancestor directory strictly above `dir` and rejects:
/// - symlinks other than root-owned OS compatibility symlinks (`/tmp`, `/var`, `/var/run`, `/var/lock`)
///   inside a root-owned non-group/world-writable parent, and
/// - group- or world-writable ancestor directories unless sticky and root-owned (e.g. `/tmp`).
#[cfg(unix)]
pub fn verify_safe_ancestor_dirs(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let mut components: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in dir.components() {
        if let std::path::Component::Normal(seg) = comp {
            components.push(seg);
        }
    }
    if components.len() <= 1 {
        return Ok(());
    }

    let mut cur = PathBuf::from("/");
    for seg in &components[..components.len() - 1] {
        let parent_dir = cur.clone();
        cur.push(seg);
        let lmeta = fs::symlink_metadata(&cur).map_err(|err| {
            HostdError::Sidecar(format!(
                "failed to stat ancestor directory {}: {err}",
                cur.display()
            ))
        })?;

        if lmeta.file_type().is_symlink() {
            let pmeta = fs::symlink_metadata(&parent_dir).map_err(|err| {
                HostdError::Sidecar(format!(
                    "failed to stat parent of symlink {}: {err}",
                    parent_dir.display()
                ))
            })?;
            let pmode = pmeta.permissions().mode() & 0o777;
            if !is_allowed_os_compat_symlink(&cur)
                || lmeta.uid() != 0
                || pmeta.uid() != 0
                || (pmode & 0o022) != 0
            {
                return Err(HostdError::Sidecar(format!(
                    "refusing Unix socket path under untrusted symlink {}",
                    cur.display()
                )));
            }
            let rmeta = fs::metadata(&cur).map_err(|err| {
                HostdError::Sidecar(format!(
                    "failed to resolve OS compat symlink {}: {err}",
                    cur.display()
                ))
            })?;
            let rmode = rmeta.permissions().mode();
            if (rmode & 0o022) != 0 && (rmeta.uid() != 0 || (rmode & 0o1000) == 0) {
                return Err(HostdError::Sidecar(format!(
                    "refusing Unix socket path under writable ancestor {} (mode {:04o})",
                    cur.display(),
                    rmode & 0o7777
                )));
            }
            continue;
        }

        let mode = lmeta.permissions().mode();
        if (mode & 0o022) != 0 && (lmeta.uid() != 0 || (mode & 0o1000) == 0) {
            return Err(HostdError::Sidecar(format!(
                "refusing Unix socket path under writable ancestor {} (mode {:04o})",
                cur.display(),
                mode & 0o7777
            )));
        }
    }
    Ok(())
}

/// Verifies `parent` is a real non-symlink directory (opened with `O_NOFOLLOW`),
/// with safe ancestors and non-world-writable permissions matching `access_mode`.
#[cfg(unix)]
pub fn verify_unix_socket_parent_nofollow(
    parent: &Path,
    access_mode: UnixSocketAccessMode,
) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    verify_safe_ancestor_dirs(parent)?;

    // Open with O_NOFOLLOW so a symlink parent fails atomically in the kernel (ELOOP).
    let dir_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow())
        .open(parent)
        .map_err(|err| {
            HostdError::Sidecar(format!(
                "refusing Unix socket parent {} (O_NOFOLLOW open failed): {err}",
                parent.display()
            ))
        })?;

    let meta = dir_file.metadata().map_err(|err| {
        HostdError::Sidecar(format!(
            "failed to stat Unix socket parent {}: {err}",
            parent.display()
        ))
    })?;

    if !meta.is_dir() {
        return Err(HostdError::Sidecar(format!(
            "Unix socket parent {} is not a directory",
            parent.display()
        )));
    }

    let perm = meta.permissions().mode() & 0o777;
    if (perm & 0o022) != 0 {
        return Err(HostdError::Sidecar(format!(
            "Unix socket parent {} must not be group- or world-writable (mode {:04o})",
            parent.display(),
            perm
        )));
    }
    if matches!(access_mode, UnixSocketAccessMode::SharedGid { .. }) && (perm & 0o007) != 0 {
        return Err(HostdError::Sidecar(format!(
            "SharedGid Unix socket parent {} must not grant world permissions (mode {:04o}; max 0750)",
            parent.display(),
            perm
        )));
    }
    Ok(())
}

/// Verifies that `sock_path` and its parent directory contain no symlinks, that
/// `sock_path` is a real Unix domain socket, and that its mode bits match `access_mode`.
#[cfg(unix)]
pub fn verify_unix_socket_nofollow(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let parent = sock_path.parent().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "Unix socket {} has no parent directory",
            sock_path.display()
        ))
    })?;
    verify_unix_socket_parent_nofollow(parent, access_mode)?;

    let meta = fs::symlink_metadata(sock_path).map_err(|err| {
        HostdError::Sidecar(format!(
            "failed to lstat Unix socket {}: {err}",
            sock_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(HostdError::Sidecar(format!(
            "refusing Unix socket {}: symlinks are forbidden",
            sock_path.display()
        )));
    }
    if !meta.file_type().is_socket() {
        return Err(HostdError::Sidecar(format!(
            "refusing {}: path is not a Unix domain socket",
            sock_path.display()
        )));
    }

    let sock_mode = meta.permissions().mode() & 0o777;
    match access_mode {
        UnixSocketAccessMode::PrivateOwnerOnly => {
            if (sock_mode & 0o077) != 0 {
                return Err(HostdError::Sidecar(format!(
                    "PrivateOwnerOnly Unix socket {} must not grant group or world permissions (mode {:04o})",
                    sock_path.display(),
                    sock_mode
                )));
            }
        }
        UnixSocketAccessMode::SharedGid { .. } => {
            if (sock_mode & 0o007) != 0 {
                return Err(HostdError::Sidecar(format!(
                    "SharedGid Unix socket {} must not grant world permissions (mode {:04o})",
                    sock_path.display(),
                    sock_mode
                )));
            }
        }
    }
    Ok(())
}

/// Connects to a sealed Unix domain socket after `O_NOFOLLOW` parent verification
/// and verifies the peer's kernel credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`).
#[cfg(unix)]
pub async fn connect_verified_unix_socket(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
) -> Result<tokio::net::UnixStream> {
    cred_policy.validate()?;
    let raw = sock_path.to_str().ok_or_else(|| {
        HostdError::Sidecar("Unix socket path must be valid UTF-8".to_owned())
    })?;
    let validated = validate_unix_socket_path(raw)?;
    verify_unix_socket_nofollow(&validated, access_mode)?;

    let stream = tokio::net::UnixStream::connect(&validated)
        .await
        .map_err(|err| {
            HostdError::Upstream(format!(
                "failed to connect to Unix socket {}: {err}",
                validated.display()
            ))
        })?;

    let cred = stream.peer_cred().map_err(|err| {
        HostdError::Sidecar(format!(
            "SO_PEERCRED verification failed on {}: {err}",
            validated.display()
        ))
    })?;
    cred_policy.check(cred.uid(), cred.gid())?;
    Ok(stream)
}

/// Healthcheck probe for `hogman-hostd bridge --check-unix <path>`.
#[cfg(unix)]
pub async fn check_unix_socket_health(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
    timeout: Duration,
) -> Result<()> {
    let _stream = tokio::time::timeout(
        timeout,
        connect_verified_unix_socket(sock_path, access_mode, cred_policy),
    )
    .await
    .map_err(|_| {
        HostdError::Sidecar(format!(
            "timed out checking Unix socket {}",
            sock_path.display()
        ))
    })??;
    Ok(())
}

/// Configuration for running `hogman-hostd` in zero-internet `bridge` mode.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Filesystem path to bind the Unix domain socket (e.g. `/run/hogman-in/app.sock`).
    pub listen_unix: PathBuf,
    /// Loopback TCP target (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub forward_tcp: SocketAddr,
    /// Directory/socket permission mode (`0700`/`0600` private or `0750`/`0660` shared-GID).
    pub access_mode: UnixSocketAccessMode,
    /// Required `SO_PEERCRED` credentials of connecting sidecar clients.
    pub peer_cred_policy: UnixPeerCredPolicy,
    /// Hard ceiling on simultaneous bridged connections.
    pub max_conns: usize,
}

impl BridgeConfig {
    /// Constructs and validates a [`BridgeConfig`].
    pub fn new(
        listen_unix: &str,
        forward_tcp: &str,
        access_mode: UnixSocketAccessMode,
        peer_cred_policy: UnixPeerCredPolicy,
        max_conns: usize,
    ) -> Result<Self> {
        let listen_unix = validate_unix_socket_path(listen_unix)?;
        let forward_tcp = validate_loopback_tcp_target(forward_tcp)?;
        peer_cred_policy.validate()?;
        let max_conns = if max_conns == 0 {
            DEFAULT_BRIDGE_MAX_CONNS
        } else {
            max_conns
        };
        Ok(Self {
            listen_unix,
            forward_tcp,
            access_mode,
            peer_cred_policy,
            max_conns,
        })
    }
}

/// Runs the zero-internet Unix-socket <-> loopback-TCP bridge until `cancel` is triggered.
///
/// Atomically stages the socket in a private temporary directory, enforces `0600` (or `0660`
/// in `SharedGid` mode), renames it into place (refusing to overwrite non-sockets or symlinks),
/// and verifies `SO_PEERCRED` on every accepted connection before dialing `forward_tcp`.
#[cfg(unix)]
pub async fn run_bridge(
    config: BridgeConfig,
    cancel: CancellationToken,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let parent = config.listen_unix.parent().ok_or_else(|| {
        HostdError::Sidecar("bridge listen_unix missing parent directory".to_owned())
    })?;

    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|err| {
            HostdError::Sidecar(format!(
                "cannot create socket parent directory {}: {err}",
                parent.display()
            ))
        })?;
        fs::set_permissions(parent, fs::Permissions::from_mode(config.access_mode.dir_mode()))
            .map_err(|err| {
                HostdError::Sidecar(format!(
                    "cannot chmod socket parent directory {}: {err}",
                    parent.display()
                ))
            })?;
    }

    verify_unix_socket_parent_nofollow(parent, config.access_mode)?;

    // Refuse to overwrite an existing symlink or non-socket file.
    if let Ok(existing) = fs::symlink_metadata(&config.listen_unix)
        && (existing.file_type().is_symlink() || !existing.file_type().is_socket())
    {
        return Err(HostdError::Sidecar(format!(
            "refusing to overwrite non-socket or symlink at {}",
            config.listen_unix.display()
        )));
    }

    // Create compact private staging dir inside `parent` so the socket is chmod'd BEFORE
    // exposure while staying well inside Unix's 104/108-byte sun_path limit.
    let nonce = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ std::process::id())
        & 0xffff;
    let stage_dir = parent.join(format!(".b{nonce:04x}"));
    fs::create_dir(&stage_dir).map_err(|err| {
        HostdError::Sidecar(format!(
            "cannot create private socket staging dir {}: {err}",
            stage_dir.display()
        ))
    })?;
    if let Err(err) = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot chmod staging dir {}: {err}",
            stage_dir.display()
        )));
    }

    let tmp_sock = stage_dir.join("s");
    let listener = match tokio::net::UnixListener::bind(&tmp_sock) {
        Ok(ln) => ln,
        Err(err) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(HostdError::Sidecar(format!(
                "cannot bind Unix socket {}: {err}",
                config.listen_unix.display()
            )));
        }
    };

    if let Err(err) = fs::set_permissions(
        &tmp_sock,
        fs::Permissions::from_mode(config.access_mode.socket_mode()),
    ) {
        drop(listener);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot chmod Unix socket {}: {err}",
            config.listen_unix.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_sock, &config.listen_unix) {
        drop(listener);
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(HostdError::Sidecar(format!(
            "cannot install Unix socket {}: {err}",
            config.listen_unix.display()
        )));
    }
    let _ = fs::remove_dir(&stage_dir);

    info!(
        listen_unix = %config.listen_unix.display(),
        forward_tcp = %config.forward_tcp,
        mode = format_args!("{:04o}", config.access_mode.socket_mode()),
        "hogman-bridge listening"
    );

    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }

    let sem = Arc::new(Semaphore::new(config.max_conns));
    let forward_tcp = config.forward_tcp;
    let cred_policy = config.peer_cred_policy;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                break;
            }
            accepted = listener.accept() => {
                let (mut unix_stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "bridge accept error");
                        continue;
                    }
                };

                let cred = match unix_stream.peer_cred() {
                    Ok(c) => c,
                    Err(err) => {
                        warn!(%err, "bridge rejected connection: SO_PEERCRED unavailable");
                        continue;
                    }
                };
                if let Err(err) = cred_policy.check(cred.uid(), cred.gid()) {
                    warn!(%err, "bridge rejected unauthorized Unix peer");
                    continue;
                }

                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                    warn!("bridge max_conns reached; dropping excess connection");
                    continue;
                };

                let conn_cancel = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let dial = tokio::time::timeout(
                        Duration::from_secs(10),
                        TcpStream::connect(forward_tcp),
                    )
                    .await;
                    let mut tcp_stream = match dial {
                        Ok(Ok(s)) => {
                            let _ = s.set_nodelay(true);
                            s
                        }
                        Ok(Err(err)) => {
                            debug!(%err, target = %forward_tcp, "bridge loopback dial failed");
                            return;
                        }
                        Err(_) => {
                            debug!(target = %forward_tcp, "bridge loopback dial timed out");
                            return;
                        }
                    };

                    tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut unix_stream, &mut tcp_stream) => {}
                    }
                });
            }
        }
    }

    // Best-effort cleanup of our socket path on clean shutdown.
    if let Ok(meta) = fs::symlink_metadata(&config.listen_unix)
        && meta.file_type().is_socket()
    {
        let _ = fs::remove_file(&config.listen_unix);
    }
    Ok(())
}

/// Configuration for CA bundle resolution in `hogman-hostd` / sealed sidecars.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaBundleConfig {
    /// Optional explicit `:ro` host CA bind-mount path (checked right after `SSL_CERT_FILE`).
    pub host_ca_mount_path: Option<PathBuf>,
    /// Baked Mozilla CA bundle path inside the container (defaults to `/etc/ssl/certs/ca-certificates.crt`).
    #[serde(default = "default_baked_ca_path")]
    pub baked_ca_path: PathBuf,
    /// Optional companion timestamp file holding build Unix seconds for the baked CA bundle.
    #[serde(default = "default_baked_ca_timestamp_path")]
    pub baked_ca_timestamp_path: PathBuf,
}

fn default_baked_ca_path() -> PathBuf {
    PathBuf::from(DEFAULT_BAKED_CA_PATH)
}

fn default_baked_ca_timestamp_path() -> PathBuf {
    PathBuf::from(DEFAULT_BAKED_CA_TIMESTAMP_PATH)
}

impl Default for CaBundleConfig {
    fn default() -> Self {
        Self {
            host_ca_mount_path: None,
            baked_ca_path: default_baked_ca_path(),
            baked_ca_timestamp_path: default_baked_ca_timestamp_path(),
        }
    }
}

/// Which CA trust source was selected at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaBundleSource {
    /// Runtime `SSL_CERT_FILE` environment variable.
    SslCertFileEnv(PathBuf),
    /// Explicit `:ro` host CA bind-mount path.
    HostCaMount(PathBuf),
    /// Baked `/etc/ssl/certs/ca-certificates.crt` file + compiled-in `webpki-roots`.
    BakedBundle(PathBuf),
    /// Compiled-in `webpki-roots` fallback (when no PEM file exists on disk).
    WebpkiRootsOnly,
}

/// Result of resolving CA trust roots at startup.
#[derive(Debug, Clone)]
pub struct CaBundleReport {
    pub source: CaBundleSource,
    pub loaded_pem_certs: Vec<CertificateDer<'static>>,
    pub baked_bundle_stale: bool,
    pub baked_bundle_age_days: Option<u64>,
}

impl CaBundleReport {
    /// Converts this report into a [`CaRootMode`] for `hogman_net::endpoint::PenEndpointConfig`.
    ///
    /// Runtime `SSL_CERT_FILE` / `:ro` host CA mounts / baked bundle certs are added as
    /// extra roots alongside `webpki-roots` (`CaRootMode::Embedded`) in sealed containers
    /// (where no OS keychain exists), or `CaRootMode::System` on standard hosts.
    pub fn to_net_ca_root_mode(&self, sealed_container: bool) -> CaRootMode {
        if sealed_container {
            CaRootMode::Embedded {
                extra_roots: self.loaded_pem_certs.clone(),
            }
        } else {
            CaRootMode::System {
                extra_roots: self.loaded_pem_certs.clone(),
                load_ssl_cert_file: false, // already resolved in precedence order
            }
        }
    }

    /// Builds a `rustls::RootCertStore` combining compiled-in `webpki-roots` plus all
    /// resolved PEM root certificates.
    pub fn to_root_cert_store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in &self.loaded_pem_certs {
            let _ = store.add(cert.clone());
        }
        store
    }
}

/// Loads CA certificates honoring strict precedence:
/// 1. Runtime `SSL_CERT_FILE` environment variable (or `ssl_cert_file_override` in tests)
/// 2. Optional `:ro` host CA bind-mount (`config.host_ca_mount_path`)
/// 3. Baked `/etc/ssl/certs/ca-certificates.crt`
/// 4. Compiled-in `webpki-roots`
///
/// Logs a clear `tracing::warn!` if the baked CA bundle timestamp is older than 12 months.
pub fn load_ca_bundle(
    config: &CaBundleConfig,
    ssl_cert_file_override: Option<&Path>,
    now_unix: u64,
) -> Result<CaBundleReport> {
    let env_path = std::env::var_os("SSL_CERT_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    load_ca_bundle_with_env(config, ssl_cert_file_override, env_path.as_deref(), now_unix)
}

/// Internal deterministic implementation of [`load_ca_bundle`] accepting an explicit
/// `env_ssl_cert_file` value instead of reading the host process's `SSL_CERT_FILE` env var.
pub(crate) fn load_ca_bundle_with_env(
    config: &CaBundleConfig,
    ssl_cert_file_override: Option<&Path>,
    env_ssl_cert_file: Option<&Path>,
    now_unix: u64,
) -> Result<CaBundleReport> {
    let (baked_bundle_stale, baked_bundle_age_days) =
        check_baked_ca_staleness(&config.baked_ca_path, &config.baked_ca_timestamp_path, now_unix);

    if baked_bundle_stale {
        warn!(
            baked_ca = %config.baked_ca_path.display(),
            age_days = baked_bundle_age_days.unwrap_or(0),
            "baked CA certificate bundle is older than 12 months; rebuild sidecar image or mount fresh host CAs via SSL_CERT_FILE"
        );
    }

    // 1. Runtime SSL_CERT_FILE takes highest precedence.
    let env_path = ssl_cert_file_override
        .or(env_ssl_cert_file)
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    if let Some(path) = env_path {
        let certs = read_pem_certs(&path)?;
        return Ok(CaBundleReport {
            source: CaBundleSource::SslCertFileEnv(path),
            loaded_pem_certs: certs,
            baked_bundle_stale,
            baked_bundle_age_days,
        });
    }

    // 2. Optional :ro host CA bind-mount.
    if let Some(host_path) = &config.host_ca_mount_path
        && host_path.exists()
    {
        let certs = read_pem_certs(host_path)?;
        return Ok(CaBundleReport {
            source: CaBundleSource::HostCaMount(host_path.clone()),
            loaded_pem_certs: certs,
            baked_bundle_stale,
            baked_bundle_age_days,
        });
    }

    // 3. Baked CA bundle inside container image.
    if config.baked_ca_path.exists() {
        let certs = read_pem_certs(&config.baked_ca_path)?;
        return Ok(CaBundleReport {
            source: CaBundleSource::BakedBundle(config.baked_ca_path.clone()),
            loaded_pem_certs: certs,
            baked_bundle_stale,
            baked_bundle_age_days,
        });
    }

    // 4. Compiled-in webpki-roots fallback.
    Ok(CaBundleReport {
        source: CaBundleSource::WebpkiRootsOnly,
        loaded_pem_certs: Vec::new(),
        baked_bundle_stale,
        baked_bundle_age_days,
    })
}

fn check_baked_ca_staleness(
    baked_ca_path: &Path,
    timestamp_path: &Path,
    now_unix: u64,
) -> (bool, Option<u64>) {
    let build_unix = if let Ok(raw) = fs::read_to_string(timestamp_path)
        && let Ok(ts) = raw.trim().parse::<u64>()
    {
        Some(ts)
    } else if let Ok(meta) = fs::metadata(baked_ca_path)
        && let Ok(mtime) = meta.modified()
        && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
    {
        Some(dur.as_secs())
    } else {
        None
    };

    let Some(ts) = build_unix else {
        return (false, None);
    };
    let age_secs = now_unix.saturating_sub(ts);
    let age_days = age_secs / (24 * 60 * 60);
    (age_secs > BAKED_CA_STALE_THRESHOLD_SECS, Some(age_days))
}

fn read_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path).map_err(|err| {
        HostdError::Sidecar(format!("failed to open CA bundle {}: {err}", path.display()))
    })?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut reader) {
        let cert = item.map_err(|err| {
            HostdError::Sidecar(format!(
                "failed to parse PEM certificate in {}: {err}",
                path.display()
            ))
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(HostdError::Sidecar(format!(
            "CA bundle {} contains zero valid PEM certificates",
            path.display()
        )));
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_unix_socket_paths_and_loopback_targets() {
        assert!(validate_unix_socket_path("/run/hogman-in/app.sock").is_ok());
        assert!(validate_unix_socket_path("@abstract").is_err());
        assert!(validate_unix_socket_path("relative/app.sock").is_err());
        assert!(validate_unix_socket_path("/run/hogman-in/../app.sock").is_err());
        assert!(validate_unix_socket_path("/run/hogman-in/").is_err());
        assert!(validate_unix_socket_path("/run/hogman\0.sock").is_err());

        assert!(validate_loopback_tcp_target("127.0.0.1:8080").is_ok());
        assert!(validate_loopback_tcp_target("[::1]:8080").is_ok());
        assert!(validate_loopback_tcp_target("0.0.0.0:8080").is_err());
        assert!(validate_loopback_tcp_target("192.168.1.10:8080").is_err());
        assert!(validate_loopback_tcp_target("localhost:8080").is_err());
        assert!(validate_loopback_tcp_target("127.0.0.1:0").is_err());
    }

    #[test]
    fn peer_cred_policy_checks_uid_and_shared_gid() {
        let strict = UnixPeerCredPolicy::sealed_default();
        assert_eq!(UnixPeerCredPolicy::default(), strict);
        assert!(strict.validate().is_ok());
        assert!(strict.check(SIDECAR_UID, SIDECAR_GID).is_ok());
        assert!(strict.check(1000, SIDECAR_GID).is_err());

        let shared = UnixPeerCredPolicy::shared_gid(Some(SIDECAR_UID), 999);
        assert!(shared.validate().is_ok());
        assert!(shared.check(SIDECAR_UID, 65532).is_ok());
        assert!(shared.check(1000, 999).is_ok());
        assert!(shared.check(1000, 1000).is_err());

        // B-H2: explicit (None, None) MUST fail closed!
        let empty = UnixPeerCredPolicy {
            expected_uid: None,
            allowed_gid: None,
        };
        assert!(matches!(empty.validate(), Err(HostdError::Forbidden(_))));
        assert!(matches!(
            empty.check(SIDECAR_UID, SIDECAR_GID),
            Err(HostdError::Forbidden(_))
        ));
        assert!(matches!(
            BridgeConfig::new(
                "/run/hogman-in/app.sock",
                "127.0.0.1:8080",
                UnixSocketAccessMode::PrivateOwnerOnly,
                empty,
                16,
            ),
            Err(HostdError::Forbidden(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_verification_rejects_group_writable_parent_and_world_accessible_socket() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        let base = PathBuf::from("/tmp").join(format!(
            "hgb-perm-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let sock_dir = base.join("sock");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let sock_path = sock_dir.join("app.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();

        // B-H7: 0770 group-writable parent dir rejected in BOTH PrivateOwnerOnly and SharedGid!
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(
            verify_unix_socket_parent_nofollow(&sock_dir, UnixSocketAccessMode::PrivateOwnerOnly)
                .is_err()
        );
        assert!(
            verify_unix_socket_parent_nofollow(
                &sock_dir,
                UnixSocketAccessMode::SharedGid { gid: 1000 }
            )
            .is_err()
        );

        // SharedGid parent dir max is 0750: 0755 must be rejected, 0750 accepted.
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            verify_unix_socket_parent_nofollow(
                &sock_dir,
                UnixSocketAccessMode::SharedGid { gid: 1000 }
            )
            .is_err()
        );
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            verify_unix_socket_parent_nofollow(
                &sock_dir,
                UnixSocketAccessMode::SharedGid { gid: 1000 }
            )
            .is_ok()
        );

        // B-H7: 0666 world-accessible socket rejected in BOTH modes!
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly)
                .is_err()
        );
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::SharedGid { gid: 1000 })
                .is_err()
        );

        // 0660 socket: rejected in PrivateOwnerOnly, allowed in SharedGid with 0750 parent.
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly)
                .is_err()
        );
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::SharedGid { gid: 1000 })
                .is_ok()
        );

        // 0700 parent + 0600 socket: allowed in PrivateOwnerOnly.
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly).is_ok()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ca_bundle_precedence_and_staleness_detection() {
        let base = std::env::temp_dir().join(format!(
            "hogman-hostd-ca-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&base).unwrap();

        let key_pair = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["ca.example".to_owned()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key_pair).unwrap();
        let pem = cert.pem();

        let baked_path = base.join("baked.crt");
        let ts_path = base.join("baked.timestamp");
        let mount_path = base.join("mount.crt");
        let env_path = base.join("env.crt");
        fs::write(&baked_path, &pem).unwrap();
        fs::write(&mount_path, &pem).unwrap();
        fs::write(&env_path, &pem).unwrap();

        let now_unix = 1_800_000_000u64;
        // 400 days old -> stale!
        let stale_ts = now_unix - (400 * 24 * 60 * 60);
        fs::write(&ts_path, stale_ts.to_string()).unwrap();

        let cfg = CaBundleConfig {
            host_ca_mount_path: Some(mount_path.clone()),
            baked_ca_path: baked_path.clone(),
            baked_ca_timestamp_path: ts_path.clone(),
        };

        // 1. SSL_CERT_FILE (explicit override or env) wins over mount and baked.
        let r1 = load_ca_bundle_with_env(&cfg, Some(&env_path), None, now_unix).unwrap();
        assert_eq!(r1.source, CaBundleSource::SslCertFileEnv(env_path.clone()));
        assert!(r1.baked_bundle_stale);
        assert_eq!(r1.baked_bundle_age_days, Some(400));

        let r1_env = load_ca_bundle_with_env(&cfg, None, Some(&env_path), now_unix).unwrap();
        assert_eq!(r1_env.source, CaBundleSource::SslCertFileEnv(env_path));
        assert!(r1_env.baked_bundle_stale);

        // 2. Host CA mount wins over baked when SSL_CERT_FILE unset (deterministic even on Ubuntu GHA).
        let r2 = load_ca_bundle_with_env(&cfg, None, None, now_unix).unwrap();
        assert_eq!(r2.source, CaBundleSource::HostCaMount(mount_path));
        assert!(r2.baked_bundle_stale);

        // 3. Baked bundle used when mount absent, fresh timestamp -> not stale.
        fs::write(&ts_path, (now_unix - 10 * 24 * 60 * 60).to_string()).unwrap();
        let cfg_baked_only = CaBundleConfig {
            host_ca_mount_path: None,
            baked_ca_path: baked_path.clone(),
            baked_ca_timestamp_path: ts_path,
        };
        let r3 = load_ca_bundle_with_env(&cfg_baked_only, None, None, now_unix).unwrap();
        assert_eq!(r3.source, CaBundleSource::BakedBundle(baked_path));
        assert!(!r3.baked_bundle_stale);
        assert_eq!(r3.baked_bundle_age_days, Some(10));

        // 4. Fallback to webpki-roots when no CA bundle file exists.
        let cfg_none = CaBundleConfig {
            host_ca_mount_path: None,
            baked_ca_path: base.join("missing.crt"),
            baked_ca_timestamp_path: base.join("missing.ts"),
        };
        let r4 = load_ca_bundle_with_env(&cfg_none, None, None, now_unix).unwrap();
        assert_eq!(r4.source, CaBundleSource::WebpkiRootsOnly);
        assert!(!r4.baked_bundle_stale);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_forbids_symlinks_and_forwards_loopback_with_peercred() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let base = PathBuf::from("/tmp").join(format!(
            "hgb-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        let sock_dir = base.join("sock");
        fs::create_dir_all(&sock_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        }

        // Start loopback echo app (accept multiple connections because the
        // client-side wrong-UID probe connects before closing locally).
        let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        let app_cancel = CancellationToken::new();
        let app_cancel_task = app_cancel.clone();
        let app_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = app_cancel_task.cancelled() => break,
                    res = app_listener.accept() => {
                        let Ok((mut s, _)) = res else { break };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 64];
                            if let Ok(n) = s.read(&mut buf).await
                                && n > 0
                            {
                                let _ = s.write_all(&buf[..n]).await;
                            }
                        });
                    }
                }
            }
        });

        let sock_path = sock_dir.join("app.sock");
        // Detect current process UID via a quick self-owned dir metadata check.
        let current_uid = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&sock_dir).unwrap().uid()
        };

        let cfg = BridgeConfig::new(
            sock_path.to_str().unwrap(),
            &app_addr.to_string(),
            UnixSocketAccessMode::PrivateOwnerOnly,
            UnixPeerCredPolicy::exact_uid(current_uid),
            16,
        )
        .unwrap();

        let cancel = CancellationToken::new();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let bridge_task = tokio::spawn(run_bridge(cfg, cancel.clone(), Some(ready_tx)));
        ready_rx.await.unwrap();

        // Symlink pointing to the real socket must be rejected!
        let symlink_path = sock_dir.join("evil-link.sock");
        std::os::unix::fs::symlink(&sock_path, &symlink_path).unwrap();
        assert!(
            connect_verified_unix_socket(
                &symlink_path,
                UnixSocketAccessMode::PrivateOwnerOnly,
                &UnixPeerCredPolicy::exact_uid(current_uid),
            )
            .await
            .is_err()
        );

        // Wrong expected UID must fail SO_PEERCRED check!
        assert!(
            connect_verified_unix_socket(
                &sock_path,
                UnixSocketAccessMode::PrivateOwnerOnly,
                &UnixPeerCredPolicy::exact_uid(current_uid.wrapping_add(1)),
            )
            .await
            .is_err()
        );

        // Valid UID connects and bridges data to loopback app!
        let mut client = connect_verified_unix_socket(
            &sock_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid),
        )
        .await
        .unwrap();
        client.write_all(b"ping-bridge").await.unwrap();
        let mut reply = [0u8; 11];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-bridge");

        cancel.cancel();
        app_cancel.cancel();
        let _ = bridge_task.await;
        let _ = app_task.await;
        let _ = fs::remove_dir_all(&base);
    }
}
