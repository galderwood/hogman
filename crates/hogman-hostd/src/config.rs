//! Strictly local-only configuration for `hogman-hostd` and sealed sidecars.
//!
//! Security invariant (V2 Blueprint Section 4.3.3):
//! - All upstream targets (`http://`, `https://`, `unix://`, static folder path,
//!   and `tcp:`/`udp:`/`tcp+udp:` game ports) live exclusively in local `hostd`
//!   configuration and are NEVER read from or mutated by remote Layer-0/1 logs.
//! - Every share FQDN is validated against the V2 flattened single-label grammar
//!   (`<share>--<pen>.<pen-apex>` or `<share>--<subpen>--<pen>.<pen-apex>`) and
//!   bound strictly to its configured `ShareScope`.

use std::collections::HashSet;
use std::fmt;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hogman_acme::{ShareFqdn, validate_pen_apex};
use hogman_dag::{Ed25519PublicKey, EntryHash, GroupId, SubPenId};
use serde::{Deserialize, Serialize};
use tracing::warn;
use url::Url;

use crate::sidecar::{
    CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode, validate_unix_socket_path,
};
use crate::ssrf::{IdentityHeaderConfig, UpstreamPolicy, validate_upstream_hostname, validate_upstream_ip};
use crate::{HostdError, Result};

/// Minimum allowed target port for Direct-Only game port shares (V1 D-92: unprivileged only).
pub const GAME_PORT_MIN: u16 = 1024;

/// V1 D-92 denylist of sensitive administrative, file-sharing, remote-desktop, and database
/// ports that MUST NEVER be exposed as Direct-Only game shares.
pub const GAME_PORT_DENYLIST: &[u16] = &[
    22, 23, 25, 53, 80, 111, 135, 137, 138, 139, 161, 389, 443, 445, 636, 1433, 1521, 2049, 2375,
    2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200, 11211, 27017,
];

/// Returns `true` if `port` is forbidden for a Direct-Only game share (privileged `< 1024`
/// or listed in [`GAME_PORT_DENYLIST`]).
#[inline]
pub fn is_denied_game_port(port: u16) -> bool {
    port < GAME_PORT_MIN || GAME_PORT_DENYLIST.contains(&port)
}

/// Monotonic nonce for atomic `0600` config saves.
static CONFIG_TMP_NONCE: AtomicU64 = AtomicU64::new(1);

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

/// Default per-peer concurrent HTTP/WebSocket stream ceiling.
pub const DEFAULT_MAX_STREAMS_PER_PEER: usize = 64;

/// Default per-share concurrent request ceiling.
pub const DEFAULT_MAX_REQUESTS_PER_SHARE: usize = 32;

/// Default TLS handshake timeout on `ALPN_WEB` streams (`5 s`).
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default HTTP header read timeout on `ALPN_WEB` streams (`10 s`).
pub const DEFAULT_HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Transport protocol for a Direct-Only game port share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameProtocol {
    Tcp,
    Udp,
    TcpUdp,
}

impl GameProtocol {
    /// Returns `true` if TCP streams are enabled for this game share.
    #[inline]
    pub const fn allows_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpUdp)
    }

    /// Returns `true` if 6-byte framed UDP datagrams are enabled for this game share.
    #[inline]
    pub const fn allows_udp(self) -> bool {
        matches!(self, Self::Udp | Self::TcpUdp)
    }
}

/// Authority scope required for a peer to access a configured share.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShareScope {
    /// Accessible to all active, non-revoked members of the pen (`<share>--<pen>.<apex>`).
    RootPen,
    /// Accessible ONLY to active members of `subpen_id` (`<share>--<subpen>--<pen>.<apex>`).
    SubPen {
        /// 16-byte opaque Layer-0 `SubPenId` encoded as 32 hex chars in JSON.
        subpen_id: SubPenId,
        /// Local human slug matching the middle label of `<share>--<subpen>--<pen>.<apex>`.
        subpen_slug: String,
    },
}

/// How `hostd` handles an upstream `Set-Cookie` header whose `Domain=` is wider
/// than the exact share FQDN (pre-PSL cookie-tossing defense).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetCookieGuardMode {
    /// Strip any offending `Set-Cookie` header while preserving host-only and exact-host cookies.
    #[default]
    Strip,
    /// Reject the entire upstream response with `502 Bad Gateway` if an offending `Set-Cookie` is seen.
    Reject,
}

/// Strictly local-only upstream backend definition for a Hogman share.
///
/// Never accepted from remote Layer-0 or Layer-1 authority payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpstreamTarget {
    /// Plain HTTP reverse proxy target (e.g. `http://127.0.0.1:8080`).
    Http {
        url: Url,
        /// Optional explicit `Host` header sent upstream (defaults to upstream authority).
        #[serde(default)]
        upstream_host: Option<String>,
    },
    /// HTTPS reverse proxy target (e.g. `https://192.168.1.10:8006`) with explicit trust pinning.
    Https {
        url: Url,
        /// Optional explicit `Host` header sent upstream.
        #[serde(default)]
        upstream_host: Option<String>,
        /// Optional PEM CA certificate file used strictly for this share's HTTPS upstream.
        #[serde(default)]
        upstream_ca_pem: Option<PathBuf>,
        /// Optional 64-hex-char SHA-256 pin of the upstream leaf certificate's SPKI DER bytes.
        #[serde(default)]
        upstream_cert_sha256: Option<String>,
        /// Optional TLS SNI / hostname override for verification when using `upstream_ca_pem`.
        #[serde(default)]
        upstream_server_name: Option<String>,
    },
    /// Local Unix domain socket upstream (default in 3-container sealed sidecar mode).
    UnixSocket {
        path: PathBuf,
        /// Optional `Host` header sent to the Unix socket app (defaults to share FQDN).
        #[serde(default)]
        upstream_host: Option<String>,
        /// Filesystem permission mode expected for the socket parent directory.
        #[serde(default)]
        access_mode: UnixSocketAccessMode,
        /// `SO_PEERCRED` peer credential verification policy for the bridge/app socket.
        #[serde(default)]
        peer_cred_policy: UnixPeerCredPolicy,
    },
    /// Confined static folder served via `cap-std` (never follows symlinks outside root).
    StaticFolder {
        root_dir: PathBuf,
        /// Whether to render a sandboxed directory listing for directories without an index.
        #[serde(default)]
        allow_directory_listing: bool,
    },
    /// Direct-Only `ALPN_GAME` port share forwarding strictly to a local game server socket.
    Game {
        protocol: GameProtocol,
        target: SocketAddr,
    },
}

/// Complete local configuration for one share hosted by `hogman-hostd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareConfig {
    /// Canonical lowercase V2 FQDN (`<share>--<pen>.<apex>` or `<share>--<subpen>--<pen>.<apex>`).
    pub fqdn: String,
    /// Authority scope enforced by `AclController` before dispatching any stream/request.
    pub scope: ShareScope,
    /// Strictly local upstream target.
    pub target: UpstreamTarget,
    /// Opt-in identity header forwarding (`X-Hogman-*` is ALWAYS stripped on ingress first).
    #[serde(default)]
    pub identity_headers: IdentityHeaderConfig,
    /// Optional per-share override of `Set-Cookie` wider-domain handling.
    #[serde(default)]
    pub set_cookie_guard: SetCookieGuardMode,
}

impl ShareConfig {
    /// Parses and validates this share's FQDN, scope consistency, and local target invariants.
    pub fn validate(&self, pen_apex: &str, policy: &UpstreamPolicy) -> Result<ShareFqdn> {
        let parsed = ShareFqdn::parse(&self.fqdn, pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid share FQDN {:?}: {err}", self.fqdn)))?;

        match (&self.scope, parsed.subpen()) {
            (ShareScope::RootPen, None) => {}
            (ShareScope::RootPen, Some(sp)) => {
                return Err(HostdError::Config(format!(
                    "share {:?} has sub-pen slug {sp:?} in FQDN but scope is RootPen",
                    self.fqdn
                )));
            }
            (ShareScope::SubPen { subpen_slug, .. }, Some(fqdn_sp)) => {
                if subpen_slug != fqdn_sp {
                    return Err(HostdError::Config(format!(
                        "share {:?} FQDN sub-pen slug {fqdn_sp:?} does not match configured subpen_slug {subpen_slug:?}",
                        self.fqdn
                    )));
                }
            }
            (ShareScope::SubPen { .. }, None) => {
                return Err(HostdError::Config(format!(
                    "share {:?} is configured with SubPen scope but FQDN has no sub-pen label",
                    self.fqdn
                )));
            }
        }

        validate_upstream_target(&self.target, policy)?;
        Ok(parsed)
    }
}

/// Validates a single local [`UpstreamTarget`] against SSRF & sidecar invariants.
pub fn validate_upstream_target(target: &UpstreamTarget, policy: &UpstreamPolicy) -> Result<()> {
    match target {
        UpstreamTarget::Http { url, .. } => {
            if url.scheme() != "http" {
                return Err(HostdError::Config(format!(
                    "Http target must use http:// scheme, got {}",
                    url.scheme()
                )));
            }
            validate_http_like_url(url, policy)?;
        }
        UpstreamTarget::Https {
            url,
            upstream_cert_sha256,
            ..
        } => {
            if url.scheme() != "https" {
                return Err(HostdError::Config(format!(
                    "Https target must use https:// scheme, got {}",
                    url.scheme()
                )));
            }
            validate_http_like_url(url, policy)?;
            if let Some(pin) = upstream_cert_sha256 {
                parse_spki_sha256_pin(pin)?;
            }
        }
        UpstreamTarget::UnixSocket {
            path,
            peer_cred_policy,
            ..
        } => {
            let raw = path.to_str().ok_or_else(|| {
                HostdError::Config("UnixSocket path must be valid UTF-8".to_owned())
            })?;
            validate_unix_socket_path(raw)?;
            peer_cred_policy.validate()?;
        }
        UpstreamTarget::StaticFolder { root_dir, .. } => {
            if root_dir.as_os_str().is_empty() {
                return Err(HostdError::Config(
                    "StaticFolder root_dir must not be empty".to_owned(),
                ));
            }
        }
        UpstreamTarget::Game { target, .. } => {
            let port = target.port();
            if is_denied_game_port(port) {
                if port < GAME_PORT_MIN {
                    return Err(HostdError::Config(format!(
                        "Game target port {port} is privileged/invalid; must be in {GAME_PORT_MIN}..=65535"
                    )));
                }
                return Err(HostdError::Config(format!(
                    "Game target port {port} is forbidden by the D-92 sensitive-service denylist"
                )));
            }
            validate_upstream_ip(target.ip(), policy)?;
        }
    }
    Ok(())
}

fn validate_http_like_url(url: &Url, policy: &UpstreamPolicy) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HostdError::Config(
            "upstream URL must not embed username/password credentials".to_owned(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        HostdError::Config("upstream URL missing host".to_owned())
    })?;
    validate_upstream_hostname(host)?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        validate_upstream_ip(ip, policy)?;
    }
    Ok(())
}

/// Parses a 64-character hex SHA-256 SPKI fingerprint into a 32-byte digest.
pub fn parse_spki_sha256_pin(hex_pin: &str) -> Result<[u8; 32]> {
    let trimmed = hex_pin.trim();
    if trimmed.len() != 64 {
        return Err(HostdError::Config(format!(
            "upstream_cert_sha256 must be 64 hex chars (32 bytes), got {} chars",
            trimmed.len()
        )));
    }
    let decoded = hex::decode(trimmed).map_err(|err| {
        HostdError::Config(format!("invalid hex in upstream_cert_sha256: {err}"))
    })?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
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
            .field("sealed_sidecar", &self.sealed_sidecar)
            .field("upstream_policy", &self.upstream_policy)
            .field("shares_count", &self.shares.len())
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("max_requests_per_share", &self.max_requests_per_share)
            .finish()
    }
}

impl HostdConfig {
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
        let raw = read_private_secret_file(path, MAX_HOSTD_CONFIG_FILE_BYTES)?;
        serde_json::from_str(&raw).map_err(|err| {
            HostdError::Config(format!(
                "failed to parse hostd config {}: {err}",
                path.display()
            ))
        })
    }

    /// Atomically writes this `HostdConfig` to `path` with strict `0600` permissions on Unix.
    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|err| {
            HostdError::Config(format!("failed to serialize hostd config: {err}"))
        })?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hostd.json");
        let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".{base_name}.tmp.{}.{nonce}", std::process::id()));

        let write_res: std::io::Result<()> = (|| {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(HostdError::Io(err));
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
        let hex_source = match (&self.host_secret_key_file, inline_trimmed.is_empty()) {
            (Some(key_path), true) => {
                read_private_secret_file(key_path, MAX_HOSTD_KEY_FILE_BYTES)?
            }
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

        let decoded = hex::decode(hex_source.trim()).map_err(|err| {
            HostdError::Config(format!("invalid hex in host secret key: {err}"))
        })?;
        if decoded.len() != 32 {
            return Err(HostdError::Config(format!(
                "host secret key must decode to 32 bytes, got {}",
                decoded.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Ok(out)
    }

    /// Returns the configured TLS handshake timeout.
    pub fn tls_handshake_timeout(&self) -> Duration {
        Duration::from_millis(self.tls_handshake_timeout_ms.max(100))
    }

    /// Returns the configured HTTP header read timeout.
    pub fn http_header_timeout(&self) -> Duration {
        Duration::from_millis(self.http_header_timeout_ms.max(100))
    }

    /// Validates all local config invariants, FQDNs, uniqueness, sealed-mode constraints,
    /// HTTPS control-plane enforcement, and SSRF bounds.
    pub fn validate(&self) -> Result<()> {
        validate_pen_apex(&self.pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid pen_apex: {err}")))?;
        let _ = self.secret_key_bytes()?;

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

        if self.max_streams_per_peer == 0 || self.max_requests_per_share == 0 {
            return Err(HostdError::Config(
                "max_streams_per_peer and max_requests_per_share must be >= 1".to_owned(),
            ));
        }

        let mut seen_fqdns = HashSet::new();
        for share in &self.shares {
            if self.sealed_sidecar && !matches!(share.target, UpstreamTarget::UnixSocket { .. }) {
                return Err(HostdError::Config(format!(
                    "sealed sidecar mode permits ONLY UnixSocket share targets; share {:?} is forbidden",
                    share.fqdn
                )));
            }
            let parsed = share.validate(&self.pen_apex, &self.upstream_policy)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_share_fqdn_and_scope_consistency() {
        let policy = UpstreamPolicy::default();

        let root_ok = ShareConfig {
            fqdn: "app--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(root_ok.validate("pens.example", &policy).is_ok());

        // Mismatch: RootPen scope on a 3-part Sub-Pen FQDN must fail.
        let mismatch = ShareConfig {
            fqdn: "app--team--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: root_ok.target.clone(),
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(mismatch.validate("pens.example", &policy).is_err());

        // Matching SubPen scope passes.
        let subpen_ok = ShareConfig {
            fqdn: "app--team--mypen.pens.example".to_owned(),
            scope: ShareScope::SubPen {
                subpen_id: SubPenId([7u8; 16]),
                subpen_slug: "team".to_owned(),
            },
            target: root_ok.target.clone(),
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(subpen_ok.validate("pens.example", &policy).is_ok());

        // IMDS target in config is rejected immediately.
        let imds_target = ShareConfig {
            fqdn: "app--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::Http {
                url: Url::parse("http://169.254.169.254/latest/meta-data/").unwrap(),
                upstream_host: None,
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(imds_target.validate("pens.example", &policy).is_err());

        // Production multi-label pen apex `p.hogpen.network` validates root & sub-pen shares
        // and rejects multi-label prefixes before `.p.hogpen.network`.
        let prod_root = ShareConfig {
            fqdn: "share--pen.p.hogpen.network".to_owned(),
            scope: ShareScope::RootPen,
            target: root_ok.target.clone(),
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(prod_root.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

        let prod_sub = ShareConfig {
            fqdn: "share--subpen--pen.p.hogpen.network".to_owned(),
            scope: ShareScope::SubPen {
                subpen_id: SubPenId([9u8; 16]),
                subpen_slug: "subpen".to_owned(),
            },
            target: root_ok.target.clone(),
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(prod_sub.validate(crate::DEFAULT_PEN_APEX, &policy).is_ok());

        let prod_multilabel = ShareConfig {
            fqdn: "a.share--pen.p.hogpen.network".to_owned(),
            scope: ShareScope::RootPen,
            target: root_ok.target,
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        };
        assert!(prod_multilabel.validate(crate::DEFAULT_PEN_APEX, &policy).is_err());
    }

    #[test]
    fn unix_socket_peer_cred_policy_defaults_to_sealed_uid_and_rejects_none_none() {
        let policy = UpstreamPolicy::default();

        // B-H2: Omitting `peer_cred_policy` in JSON deserializes to UID 65532 (sealed_default).
        let omitted_json = r#"{
            "kind": "unix_socket",
            "path": "/run/hogman-in/app.sock"
        }"#;
        let target_default: UpstreamTarget = serde_json::from_str(omitted_json).unwrap();
        match &target_default {
            UpstreamTarget::UnixSocket {
                peer_cred_policy, ..
            } => {
                assert_eq!(*peer_cred_policy, UnixPeerCredPolicy::sealed_default());
                assert_eq!(peer_cred_policy.expected_uid, Some(crate::sidecar::SIDECAR_UID));
                assert_eq!(peer_cred_policy.allowed_gid, None);
            }
            other => panic!("expected UnixSocket, got {other:?}"),
        }
        assert!(validate_upstream_target(&target_default, &policy).is_ok());

        // B-H2: Explicit (None, None) MUST fail closed with Forbidden!
        let open_json = r#"{
            "kind": "unix_socket",
            "path": "/run/hogman-in/app.sock",
            "peer_cred_policy": {
                "expected_uid": null,
                "allowed_gid": null
            }
        }"#;
        let target_open: UpstreamTarget = serde_json::from_str(open_json).unwrap();
        assert!(matches!(
            validate_upstream_target(&target_open, &policy),
            Err(HostdError::Forbidden(_))
        ));
    }

    #[test]
    fn enforces_d92_game_port_restrictions_and_loopback_default() {
        let default_policy = UpstreamPolicy::default();
        assert!(!default_policy.allow_lan_upstreams);

        // Privileged ports (< 1024) must be rejected.
        for port in [0u16, 1, 22, 80, 443, 1023] {
            let target = UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: SocketAddr::from(([127, 0, 0, 1], port)),
            };
            assert!(
                validate_upstream_target(&target, &default_policy).is_err(),
                "privileged/zero game port {port} must be rejected"
            );
        }

        // V1 D-92 sensitive service denylist ports must be rejected.
        for port in [
            22u16, 445, 1433, 1521, 2049, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 6443, 9200,
            11211, 27017,
        ] {
            let target = UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: SocketAddr::from(([127, 0, 0, 1], port)),
            };
            assert!(
                validate_upstream_target(&target, &default_policy).is_err(),
                "D-92 denylisted game port {port} must be rejected"
            );
        }

        // Standard game ports on loopback must succeed under default policy.
        for port in [25565u16, 7777, 2456, 27015] {
            let target = UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: SocketAddr::from(([127, 0, 0, 1], port)),
            };
            assert!(
                validate_upstream_target(&target, &default_policy).is_ok(),
                "game port {port} on 127.0.0.1 must succeed"
            );
        }

        // LAN game targets are rejected by default (allow_lan_upstreams = false)
        // and permitted only when explicitly opted in.
        let lan_game = UpstreamTarget::Game {
            protocol: GameProtocol::Udp,
            target: SocketAddr::from(([192, 168, 1, 20], 2456)),
        };
        assert!(validate_upstream_target(&lan_game, &default_policy).is_err());
        let lan_policy = UpstreamPolicy {
            allow_lan_upstreams: true,
            allow_public_upstreams: false,
        };
        assert!(validate_upstream_target(&lan_game, &lan_policy).is_ok());
    }

    fn base_test_config(key_hex: &str) -> HostdConfig {
        let owner_pk = hogman_dag::Ed25519SecretKey::from_bytes([0x55u8; 32]).public_key();
        HostdConfig {
            group_id: GroupId([0x11; 32]),
            pen_apex: "pens.example".to_owned(),
            host_secret_key_hex: key_hex.to_owned(),
            host_secret_key_file: None,
            pinned_genesis_hash: Some(EntryHash([0xAA; 32])),
            pinned_pk_owner: Some(owner_pk),
            min_owner_epoch: 1,
            allowed_relay_urls: vec![Url::parse("https://relay.example").unwrap()],
            allow_relay_disabled: false,
            allow_insecure_http: false,
            bind_addrs: Vec::new(),
            authority_log_path: None,
            acme_storage_dir: None,
            registry_watch: Some(RegistryWatchConfig {
                registry_url: Url::parse("https://registry.example").unwrap(),
                initial_backoff_ms: 1_000,
                max_backoff_ms: 30_000,
                allow_insecure_http: false,
            }),
            ca_bundle: CaBundleConfig::default(),
            sealed_sidecar: false,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            max_streams_per_peer: DEFAULT_MAX_STREAMS_PER_PEER,
            max_requests_per_share: DEFAULT_MAX_REQUESTS_PER_SHARE,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 10_000,
        }
    }

    #[test]
    fn mandatory_genesis_pin_and_min_owner_epoch_fail_closed() {
        let key_hex = hex::encode([0x21u8; 32]);
        let base = base_test_config(&key_hex);
        assert!(base.validate().is_ok());
        assert!(base.pinned_genesis().is_ok());

        // (None, None) MUST fail closed!
        let mut missing_both = base.clone();
        missing_both.pinned_genesis_hash = None;
        missing_both.pinned_pk_owner = None;
        assert!(
            missing_both.validate().is_err(),
            "(None, None) Genesis pin MUST fail HostdConfig::validate() closed"
        );
        assert!(missing_both.pinned_genesis().is_err());

        // Missing genesis_hash alone fails closed.
        let mut missing_hash = base.clone();
        missing_hash.pinned_genesis_hash = None;
        assert!(missing_hash.validate().is_err());

        // Missing pk_owner alone fails closed.
        let mut missing_pk = base.clone();
        missing_pk.pinned_pk_owner = None;
        assert!(missing_pk.validate().is_err());

        // Zero genesis_hash fails closed.
        let mut zero_hash = base.clone();
        zero_hash.pinned_genesis_hash = Some(EntryHash::ZERO);
        assert!(zero_hash.validate().is_err());

        // min_owner_epoch == 0 fails closed.
        let mut zero_epoch = base.clone();
        zero_epoch.min_owner_epoch = 0;
        assert!(zero_epoch.validate().is_err());
    }

    #[test]
    fn refuses_plaintext_http_control_plane_urls_by_default_and_restricts_opt_in_to_loopback() {
        let key_hex = hex::encode([0x22u8; 32]);
        let mut cfg = base_test_config(&key_hex);
        assert!(cfg.validate().is_ok());

        // http:// relay rejected by default.
        cfg.allowed_relay_urls = vec![Url::parse("http://127.0.0.1:3340").unwrap()];
        assert!(cfg.validate().is_err());

        // http:// registry rejected by default.
        let mut cfg_reg = base_test_config(&key_hex);
        cfg_reg.registry_watch.as_mut().unwrap().registry_url =
            Url::parse("http://127.0.0.1:8080").unwrap();
        assert!(cfg_reg.validate().is_err());

        // Explicit opt-in permits loopback http:// (127.0.0.1, ::1, localhost) for local tests.
        cfg.allow_insecure_http = true;
        assert!(cfg.validate().is_ok());
        cfg.allowed_relay_urls = vec![
            Url::parse("http://127.0.0.1:3340").unwrap(),
            Url::parse("http://[::1]:3340").unwrap(),
            Url::parse("http://localhost:3340").unwrap(),
        ];
        assert!(cfg.validate().is_ok());
        cfg_reg.allow_insecure_http = true;
        assert!(cfg_reg.validate().is_ok());

        // Non-loopback http:// MUST STILL be rejected even when allow_insecure_http=true (#4324)!
        for non_loopback in [
            "http://registry.example.com",
            "http://192.168.1.10:8080",
            "http://10.0.0.5:8080",
            "http://0.0.0.0:8080",
            "http://localhost.example.com:8080",
        ] {
            let mut bad_reg = base_test_config(&key_hex);
            bad_reg.allow_insecure_http = true;
            bad_reg.registry_watch.as_mut().unwrap().allow_insecure_http = true;
            bad_reg.registry_watch.as_mut().unwrap().registry_url =
                Url::parse(non_loopback).unwrap();
            assert!(
                bad_reg.validate().is_err(),
                "non-loopback {non_loopback} MUST be rejected even with allow_insecure_http=true"
            );

            let mut bad_relay = base_test_config(&key_hex);
            bad_relay.allow_insecure_http = true;
            bad_relay.allowed_relay_urls = vec![Url::parse(non_loopback).unwrap()];
            assert!(
                bad_relay.validate().is_err(),
                "non-loopback relay {non_loopback} MUST be rejected even with allow_insecure_http=true"
            );
        }
    }

    #[test]
    fn sealed_sidecar_enforces_unix_socket_targets_only() {
        let key_hex = hex::encode([0x33u8; 32]);
        let mut cfg = base_test_config(&key_hex);
        cfg.sealed_sidecar = true;

        // UnixSocket target passes in sealed sidecar mode.
        cfg.shares = vec![ShareConfig {
            fqdn: "notes--mypen.pens.example".to_owned(),
            scope: ShareScope::RootPen,
            target: UpstreamTarget::UnixSocket {
                path: PathBuf::from("/run/hogman-in/app.sock"),
                upstream_host: Some("127.0.0.1:8080".to_owned()),
                access_mode: UnixSocketAccessMode::PrivateOwnerOnly,
                peer_cred_policy: UnixPeerCredPolicy::sealed_default(),
            },
            identity_headers: IdentityHeaderConfig::default(),
            set_cookie_guard: SetCookieGuardMode::Strip,
        }];
        assert!(cfg.validate().is_ok());

        // TCP Http, Https, StaticFolder, and Game targets MUST all be rejected in sealed mode.
        for bad_target in [
            UpstreamTarget::Http {
                url: Url::parse("http://127.0.0.1:8080").unwrap(),
                upstream_host: None,
            },
            UpstreamTarget::Https {
                url: Url::parse("https://127.0.0.1:8443").unwrap(),
                upstream_host: None,
                upstream_ca_pem: None,
                upstream_cert_sha256: None,
                upstream_server_name: None,
            },
            UpstreamTarget::StaticFolder {
                root_dir: PathBuf::from("/var/www"),
                allow_directory_listing: false,
            },
            UpstreamTarget::Game {
                protocol: GameProtocol::TcpUdp,
                target: SocketAddr::from(([127, 0, 0, 1], 25565)),
            },
        ] {
            cfg.shares = vec![ShareConfig {
                fqdn: "bad--mypen.pens.example".to_owned(),
                scope: ShareScope::RootPen,
                target: bad_target,
                identity_headers: IdentityHeaderConfig::default(),
                set_cookie_guard: SetCookieGuardMode::Strip,
            }];
            assert!(
                cfg.validate().is_err(),
                "non-UnixSocket share must be rejected when sealed_sidecar=true"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn enforces_0600_0400_and_no_symlink_on_config_and_key_file() {
        use std::os::unix::fs::PermissionsExt;

        let nonce = CONFIG_TMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hogman-hostd-perms-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let key_hex = hex::encode([0x44u8; 32]);
        let key_path = dir.join("hostd_key");
        std::fs::write(&key_path, format!("{key_hex}\n")).unwrap();

        let mut cfg = base_test_config("");
        cfg.host_secret_key_file = Some(key_path.clone());

        let cfg_path = dir.join("hostd.json");
        cfg.save_to_file(&cfg_path).unwrap();

        // 0644 key file must fail closed!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(HostdConfig::load_from_file(&cfg_path).is_err());

        // 0640 key file must fail closed!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(HostdConfig::load_from_file(&cfg_path).is_err());

        // 0400 key file with 0600 hostd.json succeeds!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let loaded = HostdConfig::load_from_file(&cfg_path).expect("0400 key + 0600 config loads");
        assert_eq!(loaded.secret_key_bytes().unwrap(), [0x44u8; 32]);

        // 0644 hostd.json must fail closed!
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(HostdConfig::load_from_file(&cfg_path).is_err());

        // Restore 0600 on hostd.json; symlink to hostd.json must fail closed via O_NOFOLLOW!
        std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let symlink_cfg = dir.join("hostd-link.json");
        std::os::unix::fs::symlink(&cfg_path, &symlink_cfg).unwrap();
        assert!(HostdConfig::load_from_file(&symlink_cfg).is_err());

        // Symlink to key file must also fail closed via O_NOFOLLOW!
        let symlink_key = dir.join("hostd-key-link");
        std::os::unix::fs::symlink(&key_path, &symlink_key).unwrap();
        assert!(read_private_secret_file(&symlink_key, MAX_HOSTD_KEY_FILE_BYTES).is_err());

        // Oversized key file (> MAX_HOSTD_KEY_FILE_BYTES) must fail closed without truncation!
        let oversized_key = dir.join("oversized_key");
        std::fs::write(&oversized_key, "a".repeat((MAX_HOSTD_KEY_FILE_BYTES as usize) + 1))
            .unwrap();
        std::fs::set_permissions(&oversized_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_secret_file(&oversized_key, MAX_HOSTD_KEY_FILE_BYTES).is_err());

        // Directory path must fail closed (not a regular file).
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_private_secret_file(&dir, MAX_HOSTD_CONFIG_FILE_BYTES).is_err());

        // Restore writable mode on key_path before cleanup.
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
