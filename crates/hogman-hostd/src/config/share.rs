use std::net::SocketAddr;
use std::path::PathBuf;

use hogman_acme::ShareFqdn;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::sidecar::{UnixPeerCredPolicy, UnixSocketAccessMode, validate_unix_socket_path};
use crate::ssrf::{
    IdentityHeaderConfig, UpstreamPolicy, validate_upstream_hostname, validate_upstream_ip,
};
use crate::{HostdError, Result};

pub use hogman_net::target_validation::{GAME_PORT_DENYLIST, GAME_PORT_MIN, is_denied_game_port};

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

const fn default_true() -> bool {
    true
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_true(v: &bool) -> bool {
    *v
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
        /// Whether to render a directory listing for directories without an `index.html`.
        #[serde(default = "default_true")]
        allow_directory_listing: bool,
        /// Strict download-only drop mode: disables `index.html` auto-serving and enforces
        /// `Content-Disposition: attachment` on active web types plus `FOLDER_SANDBOX_CSP`.
        /// Defaults to `true` when omitted during deserialization so legacy configs preserve
        /// their pre-v0.2.1 sandboxed-download posture on upgrade.
        #[serde(default = "default_true")]
        download_only: bool,
        /// Opt-in flag disabling `STATIC_SITE_SANDBOX_CSP` for fully trusted static sites.
        /// Conflicts with `download_only`.
        #[serde(default, skip_serializing_if = "is_false")]
        trusted_site: bool,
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
    /// Canonical lowercase V2 FQDN (`<share>--<pen>.<apex>`).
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
    /// Host-local direct-P2P-only enforcement for Web and Folder shares.
    /// Never published in `SignedHostShares`. Forbidden on `UpstreamTarget::Game`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct_only: bool,
    /// Host-local trusted `X-Forwarded-Proto: https` and `X-Forwarded-Host: <share-fqdn>`
    /// injection for proxied Web shares (defaults to `true`; set to `false` to opt out for
    /// strict host-allowlist apps such as Rails `config.hosts`).
    /// Never published in `SignedHostShares`. Ignored on `StaticFolder` and `Game` shares.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub forwarded_headers: bool,
}

impl ShareConfig {
    /// Parses and validates this share's FQDN, scope consistency, and local target invariants.
    pub fn validate(&self, pen_apex: &str, policy: &UpstreamPolicy) -> Result<ShareFqdn> {
        let parsed = ShareFqdn::parse(&self.fqdn, pen_apex).map_err(|err| {
            HostdError::Config(format!("invalid share FQDN {:?}: {err}", self.fqdn))
        })?;

        if self.direct_only && matches!(self.target, UpstreamTarget::Game { .. }) {
            return Err(HostdError::Config(
                "game shares are already direct-only".to_owned(),
            ));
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
        UpstreamTarget::StaticFolder {
            root_dir,
            download_only,
            trusted_site,
            ..
        } => {
            if root_dir.as_os_str().is_empty() {
                return Err(HostdError::Config(
                    "StaticFolder root_dir must not be empty".to_owned(),
                ));
            }
            if *download_only && *trusted_site {
                return Err(HostdError::Config(
                    "StaticFolder cannot enable both download_only and trusted_site".to_owned(),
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
    let host = url
        .host_str()
        .ok_or_else(|| HostdError::Config("upstream URL missing host".to_owned()))?;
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
    let decoded = hex::decode(trimmed)
        .map_err(|err| HostdError::Config(format!("invalid hex in upstream_cert_sha256: {err}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}
