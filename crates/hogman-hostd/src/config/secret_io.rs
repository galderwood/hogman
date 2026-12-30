use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use tracing::warn;
use url::Url;

use crate::{HostdError, Result};

/// Monotonic nonce for atomic `0600` config saves.
pub(super) static CONFIG_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Returns the current process's effective Unix UID using zero `unsafe` code,
/// delegating to [`hogman_acme::storage::current_effective_uid`].
#[cfg(unix)]
pub fn current_effective_uid() -> Result<u32> {
    hogman_acme::storage::current_effective_uid().map_err(HostdError::Config)
}

/// Maximum size accepted when reading a custom ACME/`ns1` root CA PEM bundle (`1 MiB`).
pub const MAX_ACME_CUSTOM_ROOT_PEM_BYTES: u64 = 1024 * 1024;

/// Opens a public PEM certificate file atomically with `O_NOFOLLOW | O_NONBLOCK` on Unix,
/// verifies `fstat` (`file.metadata().file_type().is_file()`), reads bounded up to
/// `max_bytes` without truncation, and verifies the file contains at least one valid PEM
/// certificate parseable by `rustls_pemfile`.
pub fn read_validated_pem_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::unix_sock::unix_o_nofollow() | crate::unix_sock::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        HostdError::Config(format!(
            "failed to open PEM file {} with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;

    let meta = file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat PEM file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "PEM path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let expected_uid = current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid && file_uid != 0 {
            return Err(HostdError::Config(format!(
                "PEM file {} is owned by UID {file_uid}, expected current UID {expected_uid} or root (0)",
                path.display()
            )));
        }
        let file_mode = meta.permissions().mode() & 0o7777;
        if (file_mode & 0o022) != 0 {
            return Err(HostdError::Config(format!(
                "PEM file {} has unsafe permissions {:04o}; must not be group/world-writable",
                path.display(),
                file_mode
            )));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_meta = std::fs::metadata(parent).map_err(|err| {
            HostdError::Config(format!(
                "failed to stat parent directory of PEM file {}: {err}",
                path.display()
            ))
        })?;
        if !parent_meta.is_dir() {
            return Err(HostdError::Config(format!(
                "parent {} of PEM file {} must be a directory",
                parent.display(),
                path.display()
            )));
        }
        let parent_uid = parent_meta.uid();
        if parent_uid != expected_uid && parent_uid != 0 {
            return Err(HostdError::Config(format!(
                "parent directory {} of PEM file {} is owned by UID {parent_uid}, expected current UID {expected_uid} or root (0)",
                parent.display(),
                path.display()
            )));
        }
        let parent_mode = parent_meta.permissions().mode() & 0o7777;
        if (parent_mode & 0o022) != 0 {
            return Err(HostdError::Config(format!(
                "parent directory {} of PEM file {} has unsafe permissions {:04o}; must not be group/world-writable",
                parent.display(),
                path.display(),
                parent_mode
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Config(format!("failed to read PEM file {}: {err}", path.display()))
    })?;
    if bytes.is_empty() {
        return Err(HostdError::Config(format!(
            "PEM file {} must not be empty",
            path.display()
        )));
    }
    if (bytes.len() as u64) > max_bytes {
        return Err(HostdError::Config(format!(
            "PEM file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }

    let mut cursor = std::io::Cursor::new(&bytes);
    let mut cert_count = 0usize;
    for item in rustls_pemfile::certs(&mut cursor) {
        item.map_err(|err| {
            HostdError::Config(format!(
                "invalid PEM certificate in {}: {err}",
                path.display()
            ))
        })?;
        cert_count = cert_count.saturating_add(1);
    }
    if cert_count == 0 {
        return Err(HostdError::Config(format!(
            "PEM file {} contains zero valid PEM certificates",
            path.display()
        )));
    }

    Ok(bytes)
}

/// Returns `true` iff `url`'s host is strictly a local loopback host
/// (`127.0.0.0/8`, `::1`, or `localhost`).
pub fn is_loopback_control_plane_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validates a remote control-plane URL (`registry_url`, `allowed_relay_urls`),
/// refusing plaintext `http://` unless `allow_insecure_http` is explicitly enabled AND the
/// target host is strictly loopback (`127.0.0.1`, `::1`, `localhost`) (`#4322 #12`, `#4324`).
pub fn validate_control_plane_url(label: &str, url: &Url, allow_insecure_http: bool) -> Result<()> {
    if url.host_str().is_none() {
        return Err(HostdError::Config(format!("{label} missing host")));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HostdError::Config(format!(
            "{label} must not embed username/password credentials"
        )));
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if allow_insecure_http => {
            if !is_loopback_control_plane_host(url) {
                return Err(HostdError::Config(format!(
                    "{label} plaintext http:// is restricted strictly to loopback hosts (127.0.0.1, ::1, localhost) even with allow_insecure_http"
                )));
            }
            warn!(
                label,
                "allow_insecure_http enabled for loopback plaintext http:// control-plane URL; do not use in production"
            );
            Ok(())
        }
        other => Err(HostdError::Config(format!(
            "{label} must use https:// (got {other}://; enable allow_insecure_http explicitly for local loopback tests)"
        ))),
    }
}
