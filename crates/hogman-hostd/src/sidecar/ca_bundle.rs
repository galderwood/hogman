use std::fs::{self, OpenOptions};
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use hogman_net::endpoint::CaRootMode;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{HostdError, Result};

/// Default path of the baked Mozilla CA bundle inside the `FROM scratch` sidecar image.
pub const DEFAULT_BAKED_CA_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Companion file storing the Unix build timestamp (seconds) of the baked CA bundle.
pub const DEFAULT_BAKED_CA_TIMESTAMP_PATH: &str = "/etc/ssl/certs/ca-certificates.timestamp";

/// Staleness warning threshold for the baked CA bundle (12 months = 365 days).
pub const BAKED_CA_STALE_THRESHOLD_SECS: u64 = 365 * 24 * 60 * 60;

/// Maximum permitted byte size of a CA bundle PEM file (`1 MiB`).
pub const MAX_CA_BUNDLE_FILE_BYTES: u64 = 1024 * 1024;

/// Maximum permitted byte size of the baked CA bundle timestamp file (`64 bytes`).
const MAX_CA_TIMESTAMP_FILE_BYTES: u64 = 64;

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
            if let Err(err) = store.add(cert.clone()) {
                warn!(
                    %err,
                    "skipping rejected custom root CA certificate when building RootCertStore"
                );
            }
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
    load_ca_bundle_with_env(
        config,
        ssl_cert_file_override,
        env_path.as_deref(),
        now_unix,
    )
}

/// Internal deterministic implementation of [`load_ca_bundle`] accepting an explicit
/// `env_ssl_cert_file` value instead of reading the host process's `SSL_CERT_FILE` env var.
pub(crate) fn load_ca_bundle_with_env(
    config: &CaBundleConfig,
    ssl_cert_file_override: Option<&Path>,
    env_ssl_cert_file: Option<&Path>,
    now_unix: u64,
) -> Result<CaBundleReport> {
    let (baked_bundle_stale, baked_bundle_age_days) = check_baked_ca_staleness(
        &config.baked_ca_path,
        &config.baked_ca_timestamp_path,
        now_unix,
    );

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

fn read_bounded_readonly_regular_file(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Allow standard distro read-only symlinks (e.g. /etc/ssl/certs/ca-certificates.crt)
        // while still setting O_NONBLOCK so FIFOs/devices can never block startup.
        opts.custom_flags(super::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|err| {
        HostdError::Sidecar(format!("failed to open {label} {}: {err}", path.display()))
    })?;
    let meta = file.metadata().map_err(|err| {
        HostdError::Sidecar(format!("failed to fstat {label} {}: {err}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(HostdError::Sidecar(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(HostdError::Sidecar(format!(
                "{label} {} has unsafe permissions {:04o}; must not be group- or world-writable",
                path.display(),
                mode
            )));
        }
    }

    let limit = max_bytes.saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).map_err(|err| {
        HostdError::Sidecar(format!("failed to read {label} {}: {err}", path.display()))
    })?;
    if (bytes.len() as u64) > max_bytes {
        return Err(HostdError::Sidecar(format!(
            "{label} {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

fn check_baked_ca_staleness(
    baked_ca_path: &Path,
    timestamp_path: &Path,
    now_unix: u64,
) -> (bool, Option<u64>) {
    let build_unix = if let Ok(bytes) = read_bounded_readonly_regular_file(
        timestamp_path,
        MAX_CA_TIMESTAMP_FILE_BYTES,
        "CA bundle timestamp",
    ) && let Ok(raw) = std::str::from_utf8(&bytes)
        && let Ok(ts) = raw.trim().parse::<u64>()
    {
        Some(ts)
    } else if let Ok(meta) = fs::metadata(baked_ca_path)
        && meta.file_type().is_file()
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
    let bytes = read_bounded_readonly_regular_file(path, MAX_CA_BUNDLE_FILE_BYTES, "CA bundle")?;
    let mut reader = Cursor::new(&bytes);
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
