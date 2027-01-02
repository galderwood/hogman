//! Hardened owner-only Unix domain socket staging, binding, and ownership verification helpers
//! shared by the Native Messaging daemon snapshot server, daemon IPC socket, `api.sock`, and
//! `dial.sock`.

use std::io;
#[cfg(unix)]
use std::path::Path;

use thiserror::Error;

/// Errors returned while validating or binding a hardened local Unix domain socket.
#[derive(Debug, Error)]
pub enum UnixSocketError {
    #[error("{0}")]
    InsecureDaemonSocket(String),

    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Returns the current process effective UID safely without `unsafe` and without requiring
/// an active Tokio runtime (`T6-10`).
#[cfg(unix)]
pub fn current_effective_uid() -> io::Result<u32> {
    crate::peer_uid::current_uid().map_err(io::Error::other)
}

/// Verifies that `socket_path` is an authentic owner-only (`0600`) local Unix domain
/// socket belonging to the current effective UID (never a symlink or group/world-accessible).
#[cfg(unix)]
pub fn verify_unix_socket_ownership(socket_path: &Path) -> Result<u32, UnixSocketError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
        UnixSocketError::InsecureDaemonSocket(format!(
            "cannot stat daemon socket '{}': {err}",
            socket_path.display()
        ))
    })?;

    if meta.file_type().is_symlink() {
        return Err(UnixSocketError::InsecureDaemonSocket(
            "refusing symlink daemon socket".to_string(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(UnixSocketError::InsecureDaemonSocket(
            "path is not a Unix domain socket".to_string(),
        ));
    }

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "daemon socket has insecure permissions 0o{mode:03o} (expected 0o600)"
        )));
    }

    let my_uid = current_effective_uid()?;
    if meta.uid() != my_uid {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "daemon socket owned by uid {}, expected uid {my_uid}",
            meta.uid()
        )));
    }

    Ok(my_uid)
}

/// Ensures `parent` exists as a non-symlink directory owned by `expected_uid` with strict
/// `0700` permissions (verifying on an `O_NOFOLLOW` open fd before `fchmod`).
#[cfg(unix)]
pub fn ensure_secure_socket_parent(parent: &Path, expected_uid: u32) -> Result<(), UnixSocketError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    match std::fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UnixSocketError::InsecureDaemonSocket(format!(
                    "refusing symlink parent directory '{}'",
                    parent.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(UnixSocketError::InsecureDaemonSocket(format!(
                    "parent path '{}' is not a directory",
                    parent.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(UnixSocketError::InsecureDaemonSocket(format!(
                    "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
                    parent.display(),
                    meta.uid()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(err) => return Err(UnixSocketError::Io(err)),
    }

    // Open with O_NOFOLLOW and verify directory + owner UID on the open fd BEFORE fchmod(0o700).
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(crate::state::unix_o_nofollow())
        .open(parent)
        .map_err(|err| {
            UnixSocketError::InsecureDaemonSocket(format!(
                "refusing parent directory '{}' (symlinks are not allowed): {err}",
                parent.display()
            ))
        })?;
    let meta = dir_file.metadata()?;
    if !meta.file_type().is_dir() {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "parent path '{}' is not a real directory",
            parent.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
            parent.display(),
            meta.uid()
        )));
    }

    // Propagate fchmod(fd, 0o700) errors instead of ignoring them.
    dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;

    let post_meta = dir_file.metadata()?;
    if !post_meta.file_type().is_dir() {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "parent path '{}' is not a real directory",
            parent.display()
        )));
    }
    if post_meta.uid() != expected_uid {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "parent directory '{}' owned by uid {}, expected uid {expected_uid}",
            parent.display(),
            post_meta.uid()
        )));
    }
    let mode = post_meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "parent directory '{}' has insecure mode 0o{mode:03o} (expected 0o700)",
            parent.display()
        )));
    }
    Ok(())
}

/// Verifies `socket_path` either does not exist or is a Unix domain socket owned by
/// `expected_uid` (never a symlink, regular file, or foreign-owned socket).
#[cfg(unix)]
pub fn ensure_replaceable_socket_target(
    socket_path: &Path,
    expected_uid: u32,
) -> Result<(), UnixSocketError> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UnixSocketError::InsecureDaemonSocket(
                    "refusing to unlink or replace symlink at daemon socket path".to_string(),
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(UnixSocketError::InsecureDaemonSocket(format!(
                    "refusing to unlink or replace non-socket path '{}'",
                    socket_path.display()
                )));
            }
            if meta.uid() != expected_uid {
                return Err(UnixSocketError::InsecureDaemonSocket(format!(
                    "refusing to replace socket owned by uid {}, expected uid {expected_uid}",
                    meta.uid()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(UnixSocketError::Io(err)),
    }
}

/// Binds a `0600` Unix domain socket at `socket_path` inside a verified `0700` owner-only
/// parent directory by staging inside a `0700` temp subdir → `bind` → `chmod 0o600` →
/// atomic `fs::rename` onto `socket_path`, returning `(listener, expected_uid)`.
#[cfg(unix)]
pub fn bind_hardened_unix_listener(
    socket_path: &Path,
) -> Result<(tokio::net::UnixListener, u32), UnixSocketError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            UnixSocketError::InsecureDaemonSocket(format!(
                "daemon socket path '{}' has no parent directory",
                socket_path.display()
            ))
        })?;
    if socket_path.file_name().is_none() {
        return Err(UnixSocketError::InsecureDaemonSocket(format!(
            "daemon socket path '{}' has no file name",
            socket_path.display()
        )));
    }

    let expected_uid = current_effective_uid()?;
    ensure_secure_socket_parent(parent, expected_uid)?;
    ensure_replaceable_socket_target(socket_path, expected_uid)?;

    let mut rand_suffix = [0u8; 4];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rand_suffix)
        .map_err(|_| {
            UnixSocketError::Io(io::Error::other(
                "OS CSPRNG failed generating socket staging directory name",
            ))
        })?;
    let stage_dir = parent.join(format!(".s-{}", hex::encode(rand_suffix)));
    std::fs::DirBuilder::new().mode(0o700).create(&stage_dir)?;
    if let Err(err) = std::fs::set_permissions(&stage_dir, std::fs::Permissions::from_mode(0o700)) {
        let _ = std::fs::remove_dir(&stage_dir);
        return Err(UnixSocketError::Io(err));
    }

    let staged_sock = stage_dir.join("s");
    let listener = match (|| -> Result<tokio::net::UnixListener, UnixSocketError> {
        let listener = tokio::net::UnixListener::bind(&staged_sock)?;
        std::fs::set_permissions(&staged_sock, std::fs::Permissions::from_mode(0o600))?;
        ensure_replaceable_socket_target(socket_path, expected_uid)?;
        std::fs::rename(&staged_sock, socket_path)?;
        Ok(listener)
    })() {
        Ok(listener) => {
            let _ = std::fs::remove_dir(&stage_dir);
            listener
        }
        Err(err) => {
            let _ = std::fs::remove_file(&staged_sock);
            let _ = std::fs::remove_dir(&stage_dir);
            return Err(err);
        }
    };

    Ok((listener, expected_uid))
}
