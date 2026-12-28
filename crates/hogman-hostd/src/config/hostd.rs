use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hogman_acme::ns1::validate_contact_mailto;
use hogman_acme::{DEFAULT_GTS_DIRECTORY_URL, validate_pen_apex};
use hogman_dag::{
    ED25519_SIG_LEN, Ed25519PublicKey, Ed25519SecretKey, EntryHash, GroupId, PenSlugBinding,
    SigAlg, SignupAdmissionVoucher, validate_pen_slug,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::secret_io::{
    MAX_ACME_CUSTOM_ROOT_PEM_BYTES, MAX_HOSTD_CONFIG_FILE_BYTES, MAX_HOSTD_KEY_FILE_BYTES,
    read_private_secret_file, read_validated_pem_file, validate_control_plane_url,
};
use super::share::{ShareConfig, UpstreamTarget};
use super::shares_file::{LocalSharesFile, write_strict_owner_file};
use super::target_validation::{
    TargetValidationPolicy, check_forbidden_self_target, validate_folder_path_policy,
    validate_folder_target,
};
use crate::sidecar::CaBundleConfig;
use crate::ssrf::{UpstreamPolicy, unmap_ip};
use crate::{HostdError, Result};

/// Default per-peer concurrent HTTP/WebSocket stream ceiling.
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 64;

/// Default per-share concurrent request ceiling.
pub const DEFAULT_MAX_REQUESTS_PER_SHARE: usize = 32;

/// Default TLS handshake timeout on `ALPN_WEB` streams (`5 s`).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default HTTP header read timeout on `ALPN_WEB` streams (`10 s`).
pub const DEFAULT_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Default background ACME ARI / renewal check interval in seconds (1 hour).
pub const DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 3_600;

/// Minimum allowed background ACME renewal check interval in seconds.
pub const MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 10;

/// Maximum allowed background ACME renewal check interval in seconds (24 hours).
pub const MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS: u64 = 86_400;

/// Default DNS-01 propagation delay before notifying the ACME CA (2000 ms).
pub const DEFAULT_ACME_PROPAGATION_DELAY_MS: u64 = 2_000;

/// Maximum allowed DNS-01 propagation delay in milliseconds (60 s).
pub const MAX_ACME_PROPAGATION_DELAY_MS: u64 = 60_000;

/// Configuration for automatic single-SAN ACME DNS-01 issuance and ARI renewal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcmeHostdConfig {
    /// Base HTTPS URL of `ns1` (`challenge-dns`) for DNS-01 TXT, EAB, and issued-cert accounting.
    pub ns1_url: Url,
    /// Optional primary ACME CA directory URL (defaults to Let's Encrypt production;
    /// supports Let's Encrypt staging or local Pebble).
    #[serde(default)]
    pub directory_url: Option<Url>,
    /// Optional fallback ACME CA directory URL (defaults to `DEFAULT_GTS_DIRECTORY_URL`
    /// unless `disable_gts_fallback` is `true`).
    #[serde(default)]
    pub fallback_directory_url: Option<Url>,
    /// Explicitly disable fallback to Google Trust Services.
    #[serde(default)]
    pub disable_gts_fallback: bool,
    /// Optional ACME account contact URI (`mailto:...`), validated via `validate_contact_mailto`.
    #[serde(default)]
    pub contact_email: Option<String>,
    /// Optional path to a custom root CA PEM bundle (e.g. Pebble or staging PKI).
    #[serde(default)]
    pub custom_root_pem_path: Option<PathBuf>,
    /// Background ARI / renewal check interval in seconds (default `3600`, validated `10..=86_400`).
    #[serde(default = "default_renewal_check_interval_secs")]
    pub renewal_check_interval_secs: u64,
    /// DNS-01 propagation delay in milliseconds before notifying the CA (default `2000`, `<= 60_000`).
    #[serde(default = "default_propagation_delay_ms")]
    pub propagation_delay_ms: u64,
}

const fn default_renewal_check_interval_secs() -> u64 {
    DEFAULT_ACME_RENEWAL_CHECK_INTERVAL_SECS
}

const fn default_propagation_delay_ms() -> u64 {
    DEFAULT_ACME_PROPAGATION_DELAY_MS
}

impl AcmeHostdConfig {
    /// Returns the effective fallback ACME directory URL (defaulting to
    /// `DEFAULT_GTS_DIRECTORY_URL` unless `disable_gts_fallback` is `true`).
    pub fn effective_fallback_directory_url(&self) -> Option<String> {
        if self.disable_gts_fallback {
            return None;
        }
        Some(
            self.fallback_directory_url
                .as_ref()
                .map_or_else(|| DEFAULT_GTS_DIRECTORY_URL.to_owned(), Url::to_string),
        )
    }

    /// Loads and validates `custom_root_pem_path` if configured (regular file, `O_NOFOLLOW`,
    /// bounded size <= 1 MiB, non-empty valid PEM).
    pub fn load_custom_root_pem(&self) -> Result<Option<Vec<u8>>> {
        match &self.custom_root_pem_path {
            Some(path) => Ok(Some(read_validated_pem_file(
                path,
                MAX_ACME_CUSTOM_ROOT_PEM_BYTES,
            )?)),
            None => Ok(None),
        }
    }

    /// Validates all ACME URLs, contact email, timing bounds, and optional custom root CA PEM.
    pub fn validate(&self, allow_insecure_http: bool) -> Result<()> {
        validate_control_plane_url("acme.ns1_url", &self.ns1_url, allow_insecure_http)?;
        if let Some(ref dir_url) = self.directory_url {
            validate_control_plane_url("acme.directory_url", dir_url, allow_insecure_http)?;
        }
        if let Some(ref fb_url) = self.fallback_directory_url {
            validate_control_plane_url("acme.fallback_directory_url", fb_url, allow_insecure_http)?;
        }
        if let Some(ref contact) = self.contact_email {
            validate_contact_mailto(contact)
                .map_err(|err| HostdError::Config(format!("invalid acme.contact_email: {err}")))?;
        }
        if !(MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS..=MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS)
            .contains(&self.renewal_check_interval_secs)
        {
            return Err(HostdError::Config(format!(
                "acme.renewal_check_interval_secs must be in {MIN_ACME_RENEWAL_CHECK_INTERVAL_SECS}..={MAX_ACME_RENEWAL_CHECK_INTERVAL_SECS}, got {}",
                self.renewal_check_interval_secs
            )));
        }
        if self.propagation_delay_ms > MAX_ACME_PROPAGATION_DELAY_MS {
            return Err(HostdError::Config(format!(
                "acme.propagation_delay_ms must be <= {MAX_ACME_PROPAGATION_DELAY_MS}, got {}",
                self.propagation_delay_ms
            )));
        }
        let _ = self.load_custom_root_pem()?;
        Ok(())
    }
}

/// Configuration for local-first Layer-0 revocation watch stream from `hogman-registry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryWatchConfig {
    /// Base HTTPS URL of `hogman-registry` (e.g. `https://registry.example`).
    pub registry_url: Url,
    /// Initial reconnect backoff when the registry is unreachable (zero cloud kill-switch:
    /// hostd keeps serving locally during outages and reconnects when the registry returns).
    #[serde(default = "default_watch_backoff_ms")]
    pub initial_backoff_ms: u64,
    /// Maximum reconnect backoff in milliseconds.
    #[serde(default = "default_watch_max_backoff_ms")]
    pub max_backoff_ms: u64,
    /// Explicitly allow plaintext `http://` `registry_url` (strictly for local loopback tests).
    #[serde(default)]
    pub allow_insecure_http: bool,
}

impl RegistryWatchConfig {
    /// Validates `registry_url` scheme (`https://` by default unless `allow_insecure_http`).
    pub fn validate(&self, parent_allow_insecure_http: bool) -> Result<()> {
        validate_control_plane_url(
            "registry_watch.registry_url",
            &self.registry_url,
            self.allow_insecure_http || parent_allow_insecure_http,
        )
    }
}

const fn default_watch_backoff_ms() -> u64 {
    1_000
}

const fn default_watch_max_backoff_ms() -> u64 {
    30_000
}

/// Top-level local configuration for one `hogman-hostd` pen instance.
#[derive(Clone, Serialize, Deserialize)]
pub struct HostdConfig {
    /// Opaque 32-byte pen `GroupID`.
    pub group_id: GroupId,
    /// Dedicated V2 pen apex domain (e.g. `pens.example`).
    pub pen_apex: String,
    /// 32-byte per-pen HKDF transport & host signing key (hex-encoded in local config file;
    /// NEVER logged or printed in `Debug`). Omit when using `host_secret_key_file`.
    #[serde(default)]
    pub host_secret_key_hex: String,
    /// Optional path to a `0400`/`0600` owner-only file containing the 64-hex-char host
    /// secret key (e.g. Docker secret `/run/secrets/hostd_key` in sealed sidecar mode).
    #[serde(default)]
    pub host_secret_key_file: Option<PathBuf>,
    /// Mandatory pinned Genesis entry hash verified fail-closed on startup and sync (`#4324 #2b`).
    #[serde(default)]
    pub pinned_genesis_hash: Option<EntryHash>,
    /// Mandatory pinned Genesis `pk_owner` verified alongside `pinned_genesis_hash` (`#4324 #2b`).
    #[serde(default)]
    pub pinned_pk_owner: Option<Ed25519PublicKey>,
    /// Monotonic minimum `owner_epoch` floor enforced on startup and sync (`>= 1`, default `1`, `#4324 #3`).
    #[serde(default = "default_min_owner_epoch")]
    pub min_owner_epoch: u64,
    /// Authoritative list of allowed relay URLs for `hogman-net`.
    #[serde(default)]
    pub allowed_relay_urls: Vec<Url>,
    /// Permit zero relays (direct-only local LAN or loopback test mode).
    #[serde(default)]
    pub allow_relay_disabled: bool,
    /// Explicitly permit plaintext `http://` control-plane URLs (registry/relay) for local tests.
    /// Defaults to `false` (`https://` required).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Optional explicit IP socket bind addresses for the pen `iroh::Endpoint`.
    #[serde(default)]
    pub bind_addrs: Vec<SocketAddr>,
    /// Optional path to persisted canonical CBOR Layer-0 genesis + log entries.
    #[serde(default)]
    pub authority_log_path: Option<PathBuf>,
    /// Optional directory for ACME single-SAN certificate storage.
    #[serde(default)]
    pub acme_storage_dir: Option<PathBuf>,
    /// Optional automatic ACME DNS-01 issuance and ARI renewal configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme: Option<AcmeHostdConfig>,
    /// Optional owner-signed zero-CBOR `pen_slug` binding forwarded to `ns1` (`R3-ops-2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pen_slug_binding: Option<PenSlugBinding>,
    /// Optional Ed25519-signed V2 signup admission voucher forwarded to `ns1` (`challenge-dns`)
    /// during initial pen-slug binding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_voucher: Option<SignupAdmissionVoucher>,
    /// Optional `hogman-registry` watch stream configuration.
    #[serde(default)]
    pub registry_watch: Option<RegistryWatchConfig>,
    /// CA bundle resolution and freshness configuration.
    #[serde(default)]
    pub ca_bundle: CaBundleConfig,
    /// Whether `hostd` is running inside a sealed `FROM scratch` sidecar container
    /// (enforces UnixSocket-only share targets).
    #[serde(default)]
    pub sealed_sidecar: bool,
    /// Local-only SSRF / upstream egress policy.
    #[serde(default)]
    pub upstream_policy: UpstreamPolicy,
    /// Strictly local share configurations (HTTP/HTTPS/Unix/StaticFolder/Game).
    #[serde(default)]
    pub shares: Vec<ShareConfig>,
    /// Optional path to `hostd.json` on disk (runtime-only, populated automatically by
    /// `HostdConfig::load_from_file*` for live `SIGHUP` reloading of `pen_slug_binding`).
    #[serde(skip)]
    pub config_path: Option<PathBuf>,
    /// Optional path to a `0600`/`0400` `O_NOFOLLOW` JSON local shares file (`LocalSharesFile`)
    /// dynamically reloaded on `SIGHUP` without restarting `hogman-hostd`.
    /// If the file does not exist yet on startup, `hogman-hostd` starts cleanly with 0 file shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares_file: Option<PathBuf>,
    /// Optional path to a `0600`/`0400` `O_NOFOLLOW` JSON local streams file (`LocalStreamsFile`)
    /// dynamically reconciled on startup and on `SIGHUP` without restarting `hogman-hostd`.
    /// If the file does not exist yet on startup, `hogman-hostd` starts cleanly with 0 file streams.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub streams_file: Option<PathBuf>,
    /// Optional path to a `0600` `O_NOFOLLOW` PID file written while `hogman-hostd` is running
    /// and removed cleanly on shutdown so `hogman share` can safely locate and `SIGHUP` the
    /// local same-UID daemon without a control socket. Defaults to `<shares_file_dir>/hostd.pid`
    /// when `shares_file` is configured and `pid_file` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_file: Option<PathBuf>,
    /// Optional path to a `0600` `O_NOFOLLOW` JSON certificate status file (`CertStatusFile`)
    /// updated atomically by the ACME worker. Defaults to `<shares_file_dir>/cert_status.json`
    /// when `shares_file` is configured, or `<acme_storage_dir>/cert_status.json` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_status_file: Option<PathBuf>,
    /// Maximum concurrent `ALPN_WEB` streams per remote peer.
    #[serde(default = "default_max_streams_per_peer")]
    pub max_streams_per_peer: usize,
    /// Maximum concurrent requests per share.
    #[serde(default = "default_max_requests_per_share")]
    pub max_requests_per_share: usize,
    /// TLS handshake timeout in milliseconds (default 5000 ms).
    #[serde(default = "default_tls_timeout_ms")]
    pub tls_handshake_timeout_ms: u64,
    /// HTTP request header timeout in milliseconds (default 10000 ms).
    #[serde(default = "default_http_header_timeout_ms")]
    pub http_header_timeout_ms: u64,
}

const fn default_min_owner_epoch() -> u64 {
    1
}

const fn default_max_streams_per_peer() -> usize {
    DEFAULT_MAX_STREAMS_PER_PEER
}

const fn default_max_requests_per_share() -> usize {
    DEFAULT_MAX_REQUESTS_PER_SHARE
}

const fn default_tls_timeout_ms() -> u64 {
    5_000
}

const fn default_http_header_timeout_ms() -> u64 {
    10_000
}

impl fmt::Debug for HostdConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostdConfig")
            .field("group_id", &self.group_id)
            .field("pen_apex", &self.pen_apex)
            .field("host_secret_key_hex", &"<redacted>")
            .field("host_secret_key_file", &self.host_secret_key_file)
            .field("pinned_genesis_hash", &self.pinned_genesis_hash)
            .field("pinned_pk_owner", &self.pinned_pk_owner)
            .field("min_owner_epoch", &self.min_owner_epoch)
            .field("allowed_relay_urls", &self.allowed_relay_urls)
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("acme", &self.acme)
            .field("has_pen_slug_binding", &self.pen_slug_binding.is_some())
            .field("has_admission_voucher", &self.admission_voucher.is_some())
            .field("config_path", &self.config_path)
            .field("sealed_sidecar", &self.sealed_sidecar)
            .field("upstream_policy", &self.upstream_policy)
            .field("shares_count", &self.shares.len())
            .field("shares_file", &self.shares_file)
            .field("streams_file", &self.streams_file)
            .field("pid_file", &self.pid_file)
            .field("cert_status_file", &self.cert_status_file)
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("max_requests_per_share", &self.max_requests_per_share)
            .finish()
    }
}

/// Overwrites all allocated bytes (`0..capacity`) of `bytes` with zeroes via [`Zeroize`].
fn scrub_secret_vec(bytes: &mut Vec<u8>) {
    bytes.zeroize();
}

/// Overwrites all allocated bytes (`0..capacity`) of `s` with zeroes via [`Zeroize`].
fn scrub_secret_string(s: &mut String) {
    s.zeroize();
}

impl Drop for HostdConfig {
    fn drop(&mut self) {
        self.scrub_secret_key();
    }
}

impl ZeroizeOnDrop for HostdConfig {}

impl HostdConfig {
    /// Overwrites all allocated bytes of `host_secret_key_hex` with zeroes and clears it.
    pub fn scrub_secret_key(&mut self) {
        scrub_secret_string(&mut self.host_secret_key_hex);
    }

    /// Loads and validates a local JSON `HostdConfig` file from disk, enforcing
    /// non-symlink regular file + `0600`/`0400` + current-UID ownership (`#4322 #11`).
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let cfg = Self::load_from_file_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads a local JSON `HostdConfig` file atomically via `O_NOFOLLOW` + `fstat` (`0600`/`0400`,
    /// owner UID, 1 MiB cap) without running `validate()` yet (for CLI flag overrides such as
    /// `--key-file` or `sidecar`).
    pub fn load_from_file_unvalidated(path: &Path) -> Result<Self> {
        let mut raw = read_private_secret_file(path, MAX_HOSTD_CONFIG_FILE_BYTES)?;
        let parsed: std::result::Result<Self, serde_json::Error> = serde_json::from_str(&raw);
        scrub_secret_string(&mut raw);
        let mut cfg = parsed.map_err(|err| {
            let category = match err.classify() {
                serde_json::error::Category::Io => "I/O error",
                serde_json::error::Category::Syntax => "syntax error",
                serde_json::error::Category::Data => "data/schema error",
                serde_json::error::Category::Eof => "unexpected EOF",
            };
            HostdError::Config(format!(
                "failed to parse hostd config {}: {category} at line {}, column {} (details redacted)",
                path.display(),
                err.line(),
                err.column()
            ))
        })?;
        cfg.config_path = Some(path.to_path_buf());
        Ok(cfg)
    }

    /// Atomically writes this `HostdConfig` to `path` with strict `0600` permissions on Unix,
    /// `0700` parent directory enforcement, ancestor/target symlink refusal, `O_NOFOLLOW` temp
    /// file creation, and parent-directory `sync_all()`.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let mut bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize hostd config: {err}"))
        })?;
        let write_res = write_strict_owner_file(path, &bytes, MAX_HOSTD_CONFIG_FILE_BYTES);
        scrub_secret_vec(&mut bytes);
        write_res?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let dir = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    crate::sidecar::unix_o_nofollow() | crate::sidecar::unix_o_directory(),
                )
                .open(parent)
                .map_err(|err| {
                    HostdError::Config(format!(
                        "failed opening hostd config parent {} with O_DIRECTORY|O_NOFOLLOW: {err}",
                        parent.display()
                    ))
                })?;
            let meta = dir.metadata().map_err(HostdError::Io)?;
            let expected_uid = super::secret_io::current_effective_uid()?;
            if parent != Path::new(".")
                && parent != Path::new("/")
                && meta.uid() == expected_uid
                && (meta.permissions().mode() & 0o077) != 0
            {
                dir.set_permissions(std::fs::Permissions::from_mode(0o700))
                    .map_err(HostdError::Io)?;
            }
            let _ = dir.sync_all();
        }
        Ok(())
    }

    /// Returns the mandatory validated `(pinned_genesis_hash, pinned_pk_owner)` pin pair,
    /// failing closed if either field is missing, zero, or invalid (`#4324 #2b`).
    pub fn pinned_genesis(&self) -> Result<(EntryHash, Ed25519PublicKey)> {
        let Some(hash) = self.pinned_genesis_hash else {
            return Err(HostdError::Config(
                "pinned_genesis_hash is mandatory and must be configured".to_owned(),
            ));
        };
        if hash == EntryHash::ZERO {
            return Err(HostdError::Config(
                "pinned_genesis_hash must be non-zero".to_owned(),
            ));
        }
        let Some(pk) = self.pinned_pk_owner else {
            return Err(HostdError::Config(
                "pinned_pk_owner is mandatory and must be configured".to_owned(),
            ));
        };
        pk.validate()
            .map_err(|err| HostdError::Config(format!("invalid pinned_pk_owner: {err}")))?;
        Ok((hash, pk))
    }

    /// Parses the 32-byte host secret key seed from `host_secret_key_file` (opened atomically
    /// with `O_NOFOLLOW` + `fstat` `0600`/`0400` + owner UID + 4096 B cap) or inline
    /// `host_secret_key_hex`.
    pub fn secret_key_bytes(&self) -> Result<[u8; 32]> {
        let inline_trimmed = self.host_secret_key_hex.trim();
        let mut hex_source = match (&self.host_secret_key_file, inline_trimmed.is_empty()) {
            (Some(key_path), true) => read_private_secret_file(key_path, MAX_HOSTD_KEY_FILE_BYTES)?,
            (Some(_), false) => {
                return Err(HostdError::Config(
                    "configure either host_secret_key_file or host_secret_key_hex, not both"
                        .to_owned(),
                ));
            }
            (None, false) => inline_trimmed.to_owned(),
            (None, true) => {
                return Err(HostdError::Config(
                    "missing host secret key: configure host_secret_key_file or host_secret_key_hex"
                        .to_owned(),
                ));
            }
        };

        let decoded_res = hex::decode(hex_source.trim());
        scrub_secret_string(&mut hex_source);
        let mut decoded = decoded_res
            .map_err(|err| HostdError::Config(format!("invalid hex in host secret key: {err}")))?;
        if decoded.len() != 32 {
            let len = decoded.len();
            scrub_secret_vec(&mut decoded);
            return Err(HostdError::Config(format!(
                "host secret key must decode to 32 bytes, got {len}"
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        scrub_secret_vec(&mut decoded);
        Ok(out)
    }

    /// Loads the host's [`Ed25519SecretKey`] from `host_secret_key_file` or `host_secret_key_hex`.
    pub fn load_host_secret_key(&self) -> Result<Ed25519SecretKey> {
        Ok(Ed25519SecretKey::from_bytes(self.secret_key_bytes()?))
    }

    /// Returns the configured TLS handshake timeout.
    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.tls_handshake_timeout_ms.max(100))
    }

    /// Returns the configured HTTP header read timeout.
    pub fn http_header_timeout(&self) -> Duration {
        Duration::from_millis(self.http_header_timeout_ms.max(100))
    }

    /// Returns the effective PID file path: explicit `pid_file` if set, otherwise
    /// `<shares_file_dir>/hostd.pid` when `shares_file` is configured.
    pub fn effective_pid_file(&self) -> Option<PathBuf> {
        if let Some(ref path) = self.pid_file {
            return Some(path.clone());
        }
        self.shares_file.as_ref().and_then(|sf| {
            sf.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|dir| dir.join("hostd.pid"))
        })
    }

    /// Returns the effective `cert_status.json` path: explicit `cert_status_file` if set,
    /// otherwise `<shares_file_dir>/cert_status.json` when `shares_file` is configured,
    /// otherwise `<acme_storage_dir>/cert_status.json` when `acme_storage_dir` is configured.
    pub fn effective_cert_status_file(&self) -> Option<PathBuf> {
        if let Some(ref path) = self.cert_status_file {
            return Some(path.clone());
        }
        if let Some(ref sf) = self.shares_file
            && let Some(dir) = sf.parent().filter(|p| !p.as_os_str().is_empty())
        {
            return Some(dir.join("cert_status.json"));
        }
        self.acme_storage_dir
            .as_ref()
            .map(|dir| dir.join("cert_status.json"))
    }

    /// Collects sensitive daemon/state directories from this `HostdConfig` that MUST NEVER
    /// be exposed as a folder share root (nor contained inside one):
    /// `authority_log_path` parent, `host_secret_key_file` parent, `acme_storage_dir`,
    /// `shares_file` parent, `cert_status_file` (and effective) parent, and `pid_file`
    /// (and effective) parent.
    pub fn forbidden_folder_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        let push_dir = |roots: &mut Vec<PathBuf>, p: PathBuf| {
            if !p.as_os_str().is_empty() && !roots.contains(&p) {
                roots.push(p);
            }
        };
        let push_parent = |roots: &mut Vec<PathBuf>, opt: Option<&PathBuf>| {
            if let Some(p) = opt
                && let Some(parent) = p.parent().filter(|par| !par.as_os_str().is_empty())
            {
                push_dir(roots, parent.to_path_buf());
            }
        };
        push_parent(&mut roots, self.authority_log_path.as_ref());
        push_parent(&mut roots, self.host_secret_key_file.as_ref());
        if let Some(ref acme_dir) = self.acme_storage_dir {
            push_dir(&mut roots, acme_dir.clone());
        }
        push_parent(&mut roots, self.shares_file.as_ref());
        push_parent(&mut roots, self.streams_file.as_ref());
        let eff_cert_status = self.effective_cert_status_file();
        push_parent(&mut roots, self.cert_status_file.as_ref());
        push_parent(&mut roots, eff_cert_status.as_ref());
        let eff_pid = self.effective_pid_file();
        push_parent(&mut roots, self.pid_file.as_ref());
        push_parent(&mut roots, eff_pid.as_ref());
        roots
    }

    /// Builds a [`TargetValidationPolicy`] combining `bind_addrs` + `extra_addrs` and all
    /// sensitive [`Self::forbidden_folder_roots`].
    pub fn target_validation_policy(
        &self,
        extra_addrs: impl IntoIterator<Item = SocketAddr>,
    ) -> TargetValidationPolicy {
        TargetValidationPolicy::with_self_listeners(
            std::iter::empty(),
            self.bind_addrs.iter().copied().chain(extra_addrs),
        )
        .with_forbidden_folder_roots(self.forbidden_folder_roots())
    }

    /// Loads and strictly validates all active shares (inline `self.shares` merged with
    /// optional `self.shares_file`) against `target_policy` (including forbidden `hostd`
    /// self-ports/addresses, `0600`/`0400` `O_NOFOLLOW` file security, SSRF allowlist,
    /// D-92 game rules, folder symlink rejection, and `sealed_sidecar` restrictions).
    ///
    /// If `self.shares_file` does not exist yet (`ENOENT`), starts cleanly with 0 file shares.
    pub fn resolve_effective_shares(
        &self,
        target_policy: &TargetValidationPolicy,
    ) -> Result<Vec<(ShareConfig, UpstreamPolicy)>> {
        let mut out = Vec::new();
        let mut seen_fqdns = HashSet::new();

        for share in &self.shares {
            if self.sealed_sidecar && !matches!(share.target, UpstreamTarget::UnixSocket { .. }) {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY UnixSocket share targets; share {:?} is forbidden",
                    share.fqdn
                )));
            }
            let parsed = share.validate(&self.pen_apex, &self.upstream_policy)?;
            enforce_inline_share_policy(share, target_policy, true)?;
            if !seen_fqdns.insert(parsed.as_str().to_owned()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in local hostd config",
                    parsed.as_str()
                )));
            }
            out.push((share.clone(), self.upstream_policy));
        }

        if let Some(ref shares_path) = self.shares_file
            && let Some(local_file) = LocalSharesFile::load_from_file_optional(shares_path)?
        {
            let file_shares = local_file.to_share_configs(&self.pen_apex, target_policy)?;
            let file_policy = target_policy.to_upstream_policy();
            for share in file_shares {
                if self.sealed_sidecar && !matches!(share.target, UpstreamTarget::UnixSocket { .. })
                {
                    return Err(HostdError::Config(format!(
                        "sealed sidecar mode permits ONLY UnixSocket share targets; shares_file entry {:?} is forbidden",
                        share.fqdn
                    )));
                }
                if !seen_fqdns.insert(share.fqdn.clone()) {
                    return Err(HostdError::Config(format!(
                        "duplicate share FQDN {:?} across hostd.json and shares_file",
                        share.fqdn
                    )));
                }
                out.push((share, file_policy));
            }
        }

        Ok(out)
    }

    /// Validates all local config invariants, FQDNs, uniqueness, sealed-mode constraints,
    /// HTTPS control-plane enforcement, and SSRF bounds.
    pub fn validate(&self) -> Result<()> {
        let _ = self.secret_key_bytes()?;
        self.validate_without_secret_key()
    }

    /// Validates all local config invariants EXCEPT the host secret key source (used by
    /// embedded daemon hosting when an in-memory `ZeroizeOnDrop` [`Ed25519SecretKey`] is
    /// supplied via [`crate::EmbeddedHostdOptions::host_secret_key`]).
    pub fn validate_without_secret_key(&self) -> Result<()> {
        validate_pen_apex(&self.pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid pen_apex: {err}")))?;

        let _ = self.pinned_genesis()?;
        if self.min_owner_epoch < 1 {
            return Err(HostdError::Config(
                "min_owner_epoch must be >= 1".to_owned(),
            ));
        }

        if self.allow_insecure_http
            || self
                .registry_watch
                .as_ref()
                .is_some_and(|w| w.allow_insecure_http)
        {
            warn!(
                "allow_insecure_http is enabled; plaintext http:// control-plane URLs are restricted strictly to loopback hosts and must not be used in production"
            );
        }

        if self.allowed_relay_urls.is_empty() && !self.allow_relay_disabled {
            return Err(HostdError::Config(
                "allowed_relay_urls must be non-empty unless allow_relay_disabled=true".to_owned(),
            ));
        }
        for relay_url in &self.allowed_relay_urls {
            validate_control_plane_url("allowed_relay_url", relay_url, self.allow_insecure_http)?;
        }
        if let Some(ref watch) = self.registry_watch {
            watch.validate(self.allow_insecure_http)?;
        }
        if let Some(ref acme) = self.acme {
            if self.acme_storage_dir.is_none() {
                return Err(HostdError::Config(
                    "acme_storage_dir must be configured whenever acme is enabled".to_owned(),
                ));
            }
            acme.validate(self.allow_insecure_http)?;
        }
        if let Some(ref binding) = self.pen_slug_binding {
            if binding.group_id != self.group_id {
                return Err(HostdError::Config(format!(
                    "pen_slug_binding group_id {} does not match hostd config group_id {}",
                    binding.group_id.to_hex(),
                    self.group_id.to_hex()
                )));
            }
            validate_pen_slug(&binding.pen_slug).map_err(|err| {
                HostdError::Config(format!("invalid pen_slug_binding pen_slug: {err}"))
            })?;
            if binding.owner_epoch < 1 {
                return Err(HostdError::Config(
                    "pen_slug_binding owner_epoch must be >= 1".to_owned(),
                ));
            }
            if binding.sig_alg != SigAlg::Ed25519 {
                return Err(HostdError::Config(format!(
                    "unsupported pen_slug_binding sig_alg {:?}",
                    binding.sig_alg
                )));
            }
            if binding.signature.len() != ED25519_SIG_LEN {
                return Err(HostdError::Config(format!(
                    "pen_slug_binding signature must be {ED25519_SIG_LEN} bytes, got {}",
                    binding.signature.len()
                )));
            }
        }
        if let Some(ref voucher) = self.admission_voucher {
            voucher
                .validate()
                .map_err(|err| HostdError::Config(format!("invalid admission_voucher: {err}")))?;
            if voucher.group_id != self.group_id.to_hex() {
                return Err(HostdError::Config(format!(
                    "admission_voucher group_id {} does not match hostd config group_id {}",
                    voucher.group_id,
                    self.group_id.to_hex()
                )));
            }
            if let Some(ref binding) = self.pen_slug_binding
                && voucher.pen_slug != binding.pen_slug
            {
                return Err(HostdError::Config(format!(
                    "admission_voucher pen_slug {:?} does not match pen_slug_binding.pen_slug {:?}",
                    voucher.pen_slug, binding.pen_slug
                )));
            }
        }

        if self.max_streams_per_peer == 0 || self.max_requests_per_share == 0 {
            return Err(HostdError::Config(
                "max_streams_per_peer and max_requests_per_share must be >= 1".to_owned(),
            ));
        }
        if let Some(ref shares_path) = self.shares_file
            && shares_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "shares_file must not be empty when configured".to_owned(),
            ));
        }
        if let Some(ref streams_path) = self.streams_file
            && streams_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "streams_file must not be empty when configured".to_owned(),
            ));
        }
        if let Some(ref pid_path) = self.pid_file
            && pid_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "pid_file must not be empty when configured".to_owned(),
            ));
        }
        if let Some(ref cert_status_path) = self.cert_status_file
            && cert_status_path.as_os_str().is_empty()
        {
            return Err(HostdError::Config(
                "cert_status_file must not be empty when configured".to_owned(),
            ));
        }

        let self_policy = self.target_validation_policy(std::iter::empty());
        let mut seen_fqdns = HashSet::new();
        for share in &self.shares {
            if self.sealed_sidecar && !matches!(share.target, UpstreamTarget::UnixSocket { .. }) {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY UnixSocket share targets; share {:?} is forbidden",
                    share.fqdn
                )));
            }
            let parsed = share.validate(&self.pen_apex, &self.upstream_policy)?;
            if let Some(ref voucher) = self.admission_voucher
                && parsed.pen() != voucher.pen_slug
            {
                return Err(HostdError::Config(format!(
                    "share FQDN {:?} pen {:?} does not match admission_voucher.pen_slug {:?}",
                    parsed.as_str(),
                    parsed.pen(),
                    voucher.pen_slug
                )));
            }
            enforce_inline_share_policy(share, &self_policy, false)?;
            if !seen_fqdns.insert(parsed.as_str().to_owned()) {
                return Err(HostdError::Config(format!(
                    "duplicate share FQDN {:?} in local hostd config",
                    parsed.as_str()
                )));
            }
        }
        Ok(())
    }
}

pub(crate) fn enforce_inline_share_policy(
    share: &ShareConfig,
    policy: &TargetValidationPolicy,
    require_folder_on_disk: bool,
) -> Result<()> {
    match &share.target {
        UpstreamTarget::Http { url, .. } | UpstreamTarget::Https { url, .. } => {
            if let Some(port) = url.port_or_known_default() {
                match url.host() {
                    Some(url::Host::Ipv4(v4)) => {
                        let ip = std::net::IpAddr::V4(v4);
                        check_forbidden_self_target(Some(ip), ip.is_loopback(), port, policy)?;
                    }
                    Some(url::Host::Ipv6(v6)) => {
                        let ip = unmap_ip(std::net::IpAddr::V6(v6));
                        check_forbidden_self_target(Some(ip), ip.is_loopback(), port, policy)?;
                    }
                    Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("localhost") => {
                        check_forbidden_self_target(None, true, port, policy)?;
                    }
                    _ => {}
                }
            }
        }
        UpstreamTarget::Game { target, .. } => {
            let ip = unmap_ip(target.ip());
            check_forbidden_self_target(Some(ip), ip.is_loopback(), target.port(), policy)?;
        }
        UpstreamTarget::StaticFolder { root_dir, .. } => {
            if require_folder_on_disk {
                let _ = validate_folder_target(root_dir, policy)?;
            } else {
                validate_folder_path_policy(root_dir, policy)?;
            }
        }
        UpstreamTarget::UnixSocket { .. } => {}
    }
    Ok(())
}

#[cfg(test)]
mod wave4_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn load_from_file_unvalidated_redacts_json_parse_error_and_save_hardens_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "hm-hostd-w4-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // Malformed JSON containing a secret sentinel must NOT echo the secret in the parse error.
        let secret_sentinel = "SECRET_SENTINEL_DEAD_BEEF_99887766";
        let bad_path = dir.join("bad-hostd.json");
        std::fs::write(
            &bad_path,
            format!("{{\"group_id\": \"{secret_sentinel}\", \"pen_apex\": 123}}"),
        )
        .unwrap();
        std::fs::set_permissions(&bad_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let err = HostdConfig::load_from_file_unvalidated(&bad_path)
            .expect_err("malformed JSON must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("line 1") && msg.contains("details redacted"),
            "expected redacted line/column parse error, got: {msg}"
        );
        assert!(
            !msg.contains(secret_sentinel),
            "parse error MUST NOT echo secret values from hostd.json: {msg}"
        );

        // save_to_file enforces 0700 parent dir, 0600 file, and refuses symlink target.
        let sk = Ed25519SecretKey::generate().unwrap();
        let mut cfg = HostdConfig {
            group_id: GroupId::generate().unwrap(),
            pen_apex: "pens.example".to_owned(),
            host_secret_key_hex: hex::encode(sk.as_bytes()),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(EntryHash([0x11; 32])),
            pinned_pk_owner: Some(sk.public_key()),
            min_owner_epoch: 1,
            allowed_relay_urls: vec![],
            allow_relay_disabled: true,
            allow_insecure_http: false,
            bind_addrs: vec![],
            authority_log_path: None,
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            registry_watch: None,
            ca_bundle: CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: UpstreamPolicy::default(),
            shares: vec![],
            config_path: None,
            shares_file: None,
            streams_file: None,
            pid_file: None,
            cert_status_file: None,
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 10_000,
        };
        let cfg_path = dir.join("hostd.json");
        cfg.save_to_file(&cfg_path).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let link_target = dir.join("link.json");
        std::os::unix::fs::symlink(&cfg_path, &link_target).unwrap();
        assert!(cfg.save_to_file(&link_target).is_err());

        // scrub_secret_key clears host_secret_key_hex.
        assert!(!cfg.host_secret_key_hex.is_empty());
        cfg.scrub_secret_key();
        assert!(cfg.host_secret_key_hex.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostd_config_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<HostdConfig>();
    }
}
