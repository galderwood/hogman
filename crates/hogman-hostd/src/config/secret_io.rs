use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::AtomicU64;

use tracing::warn;
use url::Url;

use crate::{HostdError, Result};

/// Monotonic nonce for atomic `0600` config saves.
pub(super) static CONFIG_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

/// Returns the current process's effective Unix UID using zero `unsafe` code.
///
/// - On Linux, reads `/proc/self/status` (`Uid:` effective column, falling back to
///   `metadata("/proc/self").uid()`) with zero external binaries so `FROM scratch`
///   containers work without `/usr/bin/id`.
/// - On macOS and other Unix platforms, executes `/usr/bin/id -u` once and caches the result.
#[cfg(unix)]
pub fn current_effective_uid() -> Result<u32> {
    use std::sync::OnceLock;
    static CACHED_UID: OnceLock<u32> = OnceLock::new();
    if let Some(&uid) = CACHED_UID.get() {
        return Ok(uid);
    }

    #[cfg(target_os = "linux")]
    let uid = {
        use std::os::unix::fs::MetadataExt;
        if let Ok(status) = std::fs::read_to_string("/proc/self/status")
            && let Some(euid) = status.lines().find_map(|line| {
                let rest = line.strip_prefix("Uid:")?;
                let mut cols = rest.split_whitespace();
                let _real = cols.next()?;
                let eff = cols.next()?;
                eff.parse::<u32>().ok()
            })
        {
            euid
        } else {
            std::fs::metadata("/proc/self")
                .map_err(|err| HostdError::Config(format!("failed to determine effective UID: {err}")))?
                .uid()
        }
    };

    #[cfg(not(target_os = "linux"))]
    let uid = {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .map_err(|err| HostdError::Config(format!("failed running /usr/bin/id -u: {err}")))?;
        if !out.status.success() {
            return Err(HostdError::Config(format!(
                "/usr/bin/id -u exited with status {}",
                out.status
            )));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        s.trim()
            .parse::<u32>()
            .map_err(|err| HostdError::Config(format!("invalid UID from /usr/bin/id -u: {err}")))?
    };

    let _ = CACHED_UID.set(uid);
    Ok(uid)
}

/// Maximum size accepted when reading a local `hostd.json` config file (`1 MiB`).
pub const MAX_HOSTD_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum size accepted when reading a local `host_secret_key_file` (`4096 bytes`).
pub const MAX_HOSTD_KEY_FILE_BYTES: u64 = 4096;

/// Maximum size accepted when reading a custom ACME/`ns1` root CA PEM bundle (`1 MiB`).
pub const MAX_ACME_CUSTOM_ROOT_PEM_BYTES: u64 = 1024 * 1024;

/// Opens a sensitive local file (`hostd.json` or `host_secret_key_file`) atomically with
/// `O_NOFOLLOW` on Unix (eliminating path-swap TOCTOU), verifies `fstat` (`file.metadata()`)
/// on the ALREADY-OPEN file descriptor (`is_file()`, `(mode & 0o077) == 0`, and
/// `uid == current_effective_uid()`), and reads bounded up to `max_bytes` from THAT SAME
/// open file handle — failing closed without truncation if the file exceeds `max_bytes` (`#4324`).
pub fn read_private_secret_file(path: &Path, max_bytes: u64) -> Result<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        HostdError::Config(format!(
            "failed to open sensitive file {} with O_NOFOLLOW: {err}",
            path.display()
        ))
    })?;

    let meta = file.metadata().map_err(|err| {
        HostdError::Config(format!(
            "failed to fstat sensitive file {}: {err}",
            path.display()
        ))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Config(format!(
            "sensitive path {} must be a regular file",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o077) != 0 {
            return Err(HostdError::Config(format!(
                "sensitive file {} has unsafe permissions {:04o}; must not be group/world-accessible (require 0600 or 0400)",
                path.display(),
                mode
            )));
        }
        let expected_uid = current_effective_uid()?;
        let file_uid = meta.uid();
        if file_uid != expected_uid {
            return Err(HostdError::Config(format!(
                "sensitive file {} is owned by UID {file_uid}, expected current UID {expected_uid}",
                path.display()
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Config(format!(
            "failed to read sensitive file {}: {err}",
            path.display()
        ))
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(HostdError::Config(format!(
            "sensitive file {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }

    String::from_utf8(bytes).map_err(|err| {
        HostdError::Config(format!(
            "sensitive file {} is not valid UTF-8: {err}",
            path.display()
        ))
    })
}

/// Opens a public PEM certificate file atomically with `O_NOFOLLOW | O_NONBLOCK` on Unix,
/// verifies `fstat` (`file.metadata().file_type().is_file()`), reads bounded up to
/// `max_bytes` without truncation, and verifies the file contains at least one valid PEM
/// certificate parseable by both `rustls_pemfile` and `reqwest`.
pub fn read_validated_pem_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_nonblock());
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
        HostdError::Config(format!(
            "failed to read PEM file {}: {err}",
            path.display()
        ))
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
    let bundle = reqwest::Certificate::from_pem_bundle(&bytes).map_err(|err| {
        HostdError::Config(format!(
            "invalid PEM certificate bundle in {}: {err}",
            path.display()
        ))
    })?;
    if bundle.is_empty() {
        return Err(HostdError::Config(format!(
            "PEM file {} contains zero valid certificates",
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
pub fn validate_control_plane_url(
    label: &str,
    url: &Url,
    allow_insecure_http: bool,
) -> Result<()> {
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
