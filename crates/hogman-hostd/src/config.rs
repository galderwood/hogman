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
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use hogman_acme::{ShareFqdn, validate_pen_apex};
use hogman_dag::{GroupId, SubPenId};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::sidecar::{
    CaBundleConfig, UnixPeerCredPolicy, UnixSocketAccessMode, validate_unix_socket_path,
};
use crate::ssrf::{IdentityHeaderConfig, UpstreamPolicy, validate_upstream_hostname, validate_upstream_ip};
use crate::{HostdError, Result};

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
            if target.port() == 0 {
                return Err(HostdError::Config(
                    "Game target port must be 1..=65535".to_owned(),
                ));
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
    /// NEVER logged or printed in `Debug`).
    pub host_secret_key_hex: String,
    /// Authoritative list of allowed relay URLs for `hogman-net`.
    #[serde(default)]
    pub allowed_relay_urls: Vec<Url>,
    /// Permit zero relays (direct-only local LAN or loopback test mode).
    #[serde(default)]
    pub allow_relay_disabled: bool,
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
    /// Whether `hostd` is running inside a sealed `FROM scratch` sidecar container.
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
            .field("allowed_relay_urls", &self.allowed_relay_urls)
            .field("allow_relay_disabled", &self.allow_relay_disabled)
            .field("sealed_sidecar", &self.sealed_sidecar)
            .field("upstream_policy", &self.upstream_policy)
            .field("shares_count", &self.shares.len())
            .field("max_streams_per_peer", &self.max_streams_per_peer)
            .field("max_requests_per_share", &self.max_requests_per_share)
            .finish()
    }
}

impl HostdConfig {
    /// Loads and validates a local JSON `HostdConfig` file from disk.
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            HostdError::Config(format!(
                "failed to read hostd config {}: {err}",
                path.display()
            ))
        })?;
        let cfg: Self = serde_json::from_str(&raw).map_err(|err| {
            HostdError::Config(format!(
                "failed to parse hostd config {}: {err}",
                path.display()
            ))
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses the 32-byte host secret key seed from `host_secret_key_hex`.
    pub fn secret_key_bytes(&self) -> Result<[u8; 32]> {
        let decoded = hex::decode(self.host_secret_key_hex.trim()).map_err(|err| {
            HostdError::Config(format!("invalid hex in host_secret_key_hex: {err}"))
        })?;
        if decoded.len() != 32 {
            return Err(HostdError::Config(format!(
                "host_secret_key_hex must decode to 32 bytes, got {}",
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

    /// Validates all local config invariants, FQDNs, uniqueness, and SSRF bounds.
    pub fn validate(&self) -> Result<()> {
        validate_pen_apex(&self.pen_apex)
            .map_err(|err| HostdError::Config(format!("invalid pen_apex: {err}")))?;
        let _ = self.secret_key_bytes()?;

        if self.allowed_relay_urls.is_empty() && !self.allow_relay_disabled {
            return Err(HostdError::Config(
                "allowed_relay_urls must be non-empty unless allow_relay_disabled=true".to_owned(),
            ));
        }

        if self.max_streams_per_peer == 0 || self.max_requests_per_share == 0 {
            return Err(HostdError::Config(
                "max_streams_per_peer and max_requests_per_share must be >= 1".to_owned(),
            ));
        }

        let mut seen_fqdns = HashSet::new();
        for share in &self.shares {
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
}
