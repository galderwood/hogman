//! Hardened Unix domain socket path, ancestor, `O_NOFOLLOW`, `O_PATH` (Linux), and
//! kernel `SO_PEERCRED` (`LOCAL_PEERCRED` on macOS/BSD) verification helpers.
//!
//! Security contracts:
//! - Enforces `0700` private owner-only socket parent directory and `0600` Unix socket mode.
//! - Walks ancestor directories rejecting untrusted symlinks and non-sticky writable dirs.
//! - Opens parent directories with `O_DIRECTORY | O_NOFOLLOW` and on Linux verifies the socket
//!   leaf via kernel-atomic `O_PATH | O_NOFOLLOW` -> `fstat` -> `/proc/self/fd/<fd>` connect
//!   in 100% safe Rust.
//! - Verifies peer credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) fail-closed on connect.

#[cfg(unix)]
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{HostdError, Result};

/// Default private socket parent directory mode (`rwx------`).
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Default private Unix socket file mode (`rw-------`).
pub const PRIVATE_SOCK_MODE: u32 = 0o600;

/// Platform-exact `O_NONBLOCK`, `O_NOFOLLOW`, and `O_DIRECTORY` flag values re-exported
/// from [`hogman_acme::storage`].
#[cfg(unix)]
pub use hogman_acme::storage::{unix_o_directory, unix_o_nofollow, unix_o_nonblock};
/// Linux-exact `O_PATH` flag re-exported from [`hogman_acme::storage`] for kernel-atomic
/// `O_PATH | O_NOFOLLOW` Unix socket leaf verification in 100% safe Rust (`Sec P1-5`).
#[cfg(target_os = "linux")]
pub use hogman_acme::storage::unix_o_path;

/// Filesystem permission mode for local Unix domain sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum UnixSocketAccessMode {
    /// Strict owner-only `0700` dir / `0600` socket.
    #[default]
    PrivateOwnerOnly,
}

impl UnixSocketAccessMode {
    /// Required parent directory permission bits.
    #[inline]
    pub const fn dir_mode(self) -> u32 {
        match self {
            Self::PrivateOwnerOnly => PRIVATE_DIR_MODE,
        }
    }

    /// Required socket file permission bits.
    #[inline]
    pub const fn socket_mode(self) -> u32 {
        match self {
            Self::PrivateOwnerOnly => PRIVATE_SOCK_MODE,
        }
    }
}

/// Peer credential (`SO_PEERCRED` / `LOCAL_PEERCRED`) verification policy for Unix sockets.
///
/// Leaving both `expected_uid` and `allowed_gid` as `None` fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnixPeerCredPolicy {
    /// If `Some(uid)`, peer effective UID must match `uid` (unless `allowed_gid` matches).
    pub expected_uid: Option<u32>,
    /// Optional allowed GID permitted when evaluating peer credentials.
    pub allowed_gid: Option<u32>,
}

impl UnixPeerCredPolicy {
    /// Policy requiring exact UID match.
    pub const fn exact_uid(uid: u32) -> Self {
        Self {
            expected_uid: Some(uid),
            allowed_gid: None,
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

#[cfg(unix)]
fn check_owner_against_access_mode(
    path: &Path,
    label: &str,
    uid: u32,
    gid: u32,
    access_mode: UnixSocketAccessMode,
    cred_policy: Option<&UnixPeerCredPolicy>,
) -> Result<()> {
    if let Some(policy) = cred_policy {
        policy.check(uid, gid).map_err(|err| {
            HostdError::Sidecar(format!(
                "{label} {} ownership (uid={uid}, gid={gid}) violates peer cred policy: {err}",
                path.display()
            ))
        })?;
        return Ok(());
    }
    let expected_uid = crate::config::current_effective_uid()?;
    match access_mode {
        UnixSocketAccessMode::PrivateOwnerOnly => {
            if uid != expected_uid {
                return Err(HostdError::Sidecar(format!(
                    "PrivateOwnerOnly {label} {} is owned by UID {uid}, expected UID {expected_uid}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Verifies `parent` is a real non-symlink directory (opened with `O_DIRECTORY | O_NOFOLLOW`),
/// with safe ancestors, strict permissions matching `access_mode` (`0700` for `PrivateOwnerOnly`),
/// and owner UID matching the current process.
#[cfg(unix)]
pub fn verify_unix_socket_parent_nofollow(
    parent: &Path,
    access_mode: UnixSocketAccessMode,
) -> Result<()> {
    verify_unix_socket_parent_nofollow_inner(parent, access_mode, None)
}

/// Same as [`verify_unix_socket_parent_nofollow`], enforcing ownership against an explicit
/// [`UnixPeerCredPolicy`].
#[cfg(unix)]
pub fn verify_unix_socket_parent_nofollow_for_policy(
    parent: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
) -> Result<()> {
    cred_policy.validate()?;
    verify_unix_socket_parent_nofollow_inner(parent, access_mode, Some(cred_policy))
}

#[cfg(unix)]
fn verify_unix_socket_parent_nofollow_inner(
    parent: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: Option<&UnixPeerCredPolicy>,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    verify_safe_ancestor_dirs(parent)?;

    // Open with O_DIRECTORY | O_NOFOLLOW so a symlink or non-directory fails atomically in the kernel.
    let dir_file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_nofollow() | unix_o_directory())
        .open(parent)
        .map_err(|err| {
            HostdError::Sidecar(format!(
                "refusing Unix socket parent {} (O_DIRECTORY|O_NOFOLLOW open failed): {err}",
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

    let perm = meta.permissions().mode() & 0o7777;
    match access_mode {
        UnixSocketAccessMode::PrivateOwnerOnly => {
            if (perm & 0o077) != 0 {
                return Err(HostdError::Sidecar(format!(
                    "PrivateOwnerOnly Unix socket parent {} must not grant group or world permissions (mode {:04o}; require 0700)",
                    parent.display(),
                    perm
                )));
            }
        }
    }

    check_owner_against_access_mode(
        parent,
        "Unix socket parent",
        meta.uid(),
        meta.gid(),
        access_mode,
        cred_policy,
    )?;
    Ok(())
}

/// Verifies that `sock_path` and its parent directory contain no symlinks, that
/// `sock_path` is a real Unix domain socket, and that its mode bits and owner match `access_mode`.
#[cfg(unix)]
pub fn verify_unix_socket_nofollow(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
) -> Result<()> {
    verify_unix_socket_nofollow_inner(sock_path, access_mode, None)
}

/// Same as [`verify_unix_socket_nofollow`], enforcing parent and socket ownership against an
/// explicit [`UnixPeerCredPolicy`].
#[cfg(unix)]
pub fn verify_unix_socket_nofollow_for_policy(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
) -> Result<()> {
    cred_policy.validate()?;
    verify_unix_socket_nofollow_inner(sock_path, access_mode, Some(cred_policy))
}

#[cfg(unix)]
fn verify_unix_socket_nofollow_inner(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: Option<&UnixPeerCredPolicy>,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let parent = sock_path.parent().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "Unix socket {} has no parent directory",
            sock_path.display()
        ))
    })?;
    verify_unix_socket_parent_nofollow_inner(parent, access_mode, cred_policy)?;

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
    }

    check_owner_against_access_mode(
        sock_path,
        "Unix socket",
        meta.uid(),
        meta.gid(),
        access_mode,
        cred_policy,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_and_verify_unix_socket_o_path(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
) -> Result<fs::File> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    let parent = sock_path.parent().ok_or_else(|| {
        HostdError::Sidecar(format!(
            "Unix socket {} has no parent directory",
            sock_path.display()
        ))
    })?;
    verify_unix_socket_parent_nofollow_inner(parent, access_mode, Some(cred_policy))?;

    // Kernel-atomic O_PATH | O_NOFOLLOW open on the socket leaf eliminates the lstat -> connect
    // TOCTOU window in 100% safe Rust (`Sec P1-5`).
    let leaf_fd = fs::OpenOptions::new()
        .read(true)
        .custom_flags(unix_o_path() | unix_o_nofollow())
        .open(sock_path)
        .map_err(|err| {
            HostdError::Sidecar(format!(
                "refusing Unix socket {} (O_PATH|O_NOFOLLOW open failed): {err}",
                sock_path.display()
            ))
        })?;
    let meta = leaf_fd.metadata().map_err(|err| {
        HostdError::Sidecar(format!(
            "failed to fstat Unix socket {}: {err}",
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
    }

    check_owner_against_access_mode(
        sock_path,
        "Unix socket",
        meta.uid(),
        meta.gid(),
        access_mode,
        Some(cred_policy),
    )?;
    Ok(leaf_fd)
}

/// Connects to a local Unix domain socket after `O_NOFOLLOW` parent verification
/// (and kernel-atomic `O_PATH | O_NOFOLLOW` -> `fstat` -> `/proc/self/fd/<fd>` connect on Linux,
/// offloaded to `spawn_blocking` in 100% safe Rust) and verifies the peer's kernel credentials
/// (`SO_PEERCRED` / `LOCAL_PEERCRED`).
#[cfg(unix)]
pub async fn connect_verified_unix_socket(
    sock_path: &Path,
    access_mode: UnixSocketAccessMode,
    cred_policy: &UnixPeerCredPolicy,
) -> Result<tokio::net::UnixStream> {
    cred_policy.validate()?;
    let raw = sock_path
        .to_str()
        .ok_or_else(|| HostdError::Sidecar("Unix socket path must be valid UTF-8".to_owned()))?;
    let validated = validate_unix_socket_path(raw)?;

    #[cfg(target_os = "linux")]
    let stream = {
        use std::os::fd::AsRawFd;

        let validated_clone = validated.clone();
        let cred_policy_copy = *cred_policy;
        let leaf_fd = tokio::task::spawn_blocking(move || {
            open_and_verify_unix_socket_o_path(&validated_clone, access_mode, &cred_policy_copy)
        })
        .await
        .map_err(|err| {
            HostdError::Sidecar(format!("Unix socket verification task panicked: {err}"))
        })??;

        let proc_fd_path = format!("/proc/self/fd/{}", leaf_fd.as_raw_fd());
        let stream = tokio::net::UnixStream::connect(&proc_fd_path)
            .await
            .map_err(|err| {
                HostdError::Upstream(format!(
                    "failed to connect to Unix socket {}: {err}",
                    validated.display()
                ))
            })?;
        // Keep `leaf_fd` alive across `connect(2)` so `/proc/self/fd/<fd>` stays pinned to the
        // exact verified socket inode until after the connection completes.
        drop(leaf_fd);
        stream
    };

    #[cfg(not(target_os = "linux"))]
    let stream = {
        let validated_clone = validated.clone();
        let cred_policy_copy = *cred_policy;
        tokio::task::spawn_blocking(move || {
            verify_unix_socket_nofollow_for_policy(&validated_clone, access_mode, &cred_policy_copy)
        })
        .await
        .map_err(|err| {
            HostdError::Sidecar(format!("Unix socket verification task panicked: {err}"))
        })??;

        tokio::net::UnixStream::connect(&validated)
            .await
            .map_err(|err| {
                HostdError::Upstream(format!(
                    "failed to connect to Unix socket {}: {err}",
                    validated.display()
                ))
            })?
    };

    let cred = stream.peer_cred().map_err(|err| {
        HostdError::Sidecar(format!(
            "SO_PEERCRED verification failed on {}: {err}",
            validated.display()
        ))
    })?;
    cred_policy.check(cred.uid(), cred.gid())?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use crate::HostdError;

    #[test]
    fn validates_unix_socket_paths() {
        assert!(validate_unix_socket_path("/run/hogman-in/app.sock").is_ok());
        assert!(validate_unix_socket_path("@abstract").is_err());
        assert!(validate_unix_socket_path("relative/app.sock").is_err());
        assert!(validate_unix_socket_path("/run/hogman-in/../app.sock").is_err());
        assert!(validate_unix_socket_path("/run/hogman-in/").is_err());
        assert!(validate_unix_socket_path("/run/hogman\0.sock").is_err());
    }

    #[test]
    fn peer_cred_policy_checks_uid_and_fails_closed_when_empty() {
        let strict = UnixPeerCredPolicy::exact_uid(1000);
        assert!(strict.validate().is_ok());
        assert!(strict.check(1000, 1000).is_ok());
        assert!(strict.check(1001, 1000).is_err());

        // B-H2: explicit (None, None) MUST fail closed!
        let empty = UnixPeerCredPolicy {
            expected_uid: None,
            allowed_gid: None,
        };
        assert!(matches!(empty.validate(), Err(HostdError::Forbidden(_))));
        assert!(matches!(
            empty.check(1000, 1000),
            Err(HostdError::Forbidden(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_verification_rejects_group_writable_parent_and_world_accessible_socket() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

        // 0770, 0755, and 0750 parent directories must all be rejected in PrivateOwnerOnly.
        for bad_mode in [0o770, 0o755, 0o750] {
            fs::set_permissions(&sock_dir, fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                verify_unix_socket_parent_nofollow(
                    &sock_dir,
                    UnixSocketAccessMode::PrivateOwnerOnly
                )
                .is_err(),
                "PrivateOwnerOnly must reject {:04o} parent directory",
                bad_mode
            );
        }

        // Mismatched expected UID policy must fail parent/socket verification fail-closed.
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let current_uid = fs::metadata(&sock_dir).unwrap().uid();
        assert!(
            verify_unix_socket_nofollow_for_policy(
                &sock_path,
                UnixSocketAccessMode::PrivateOwnerOnly,
                &UnixPeerCredPolicy::exact_uid(current_uid.wrapping_add(1)),
            )
            .is_err(),
            "mismatched expected UID policy must fail parent/socket verification"
        );
        assert!(
            verify_unix_socket_nofollow_for_policy(
                &sock_path,
                UnixSocketAccessMode::PrivateOwnerOnly,
                &UnixPeerCredPolicy::exact_uid(current_uid),
            )
            .is_ok()
        );

        // 0666 and 0660 sockets must be rejected in PrivateOwnerOnly.
        for bad_sock_mode in [0o666, 0o660] {
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(bad_sock_mode)).unwrap();
            assert!(
                verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly)
                    .is_err()
            );
        }

        // 0700 parent + 0600 socket: allowed in PrivateOwnerOnly.
        fs::set_permissions(&sock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            verify_unix_socket_nofollow(&sock_path, UnixSocketAccessMode::PrivateOwnerOnly).is_ok()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_verified_unix_socket_rejects_symlinks_and_wrong_uid() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let base = PathBuf::from("/tmp").join(format!(
            "hgb-conn-{}",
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
        let listener = UnixListener::bind(&sock_path).unwrap();
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let current_uid = fs::metadata(&sock_dir).unwrap().uid();

        let echo_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 32];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let _ = stream.write_all(&buf[..n]).await;
                }
            }
        });

        // Symlink pointing to the real socket must be rejected fail-closed.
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

        // Wrong expected UID must fail SO_PEERCRED verification.
        assert!(
            connect_verified_unix_socket(
                &sock_path,
                UnixSocketAccessMode::PrivateOwnerOnly,
                &UnixPeerCredPolicy::exact_uid(current_uid.wrapping_add(1)),
            )
            .await
            .is_err()
        );

        // Valid UID connects and exchanges data cleanly.
        let mut client = connect_verified_unix_socket(
            &sock_path,
            UnixSocketAccessMode::PrivateOwnerOnly,
            &UnixPeerCredPolicy::exact_uid(current_uid),
        )
        .await
        .unwrap();
        client.write_all(b"ping-uds").await.unwrap();
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping-uds");

        let _ = echo_task.await;
        let _ = fs::remove_dir_all(&base);
    }
}
