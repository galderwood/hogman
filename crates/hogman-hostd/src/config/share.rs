use std::path::PathBuf;

use hogman_acme::ShareFqdn;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::sidecar::{UnixPeerCredPolicy, UnixSocketAccessMode, validate_unix_socket_path};
use crate::ssrf::{UpstreamPolicy, validate_upstream_hostname, validate_upstream_ip};
use crate::{HostdError, Result};

pub use hogman_net::target_validation::{GAME_PORT_DENYLIST, GAME_PORT_MIN, is_denied_game_port};

/// Transport protocol for a hosted TCP (`ALPN_STREAM`) or Direct-Only UDP/TCP+UDP (`ALPN_GAME`)
/// listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameProtocol {
    #[default]
    Tcp,
    Udp,
    TcpUdp,
}

impl GameProtocol {
    /// Returns `true` if TCP streams are enabled for this listener.
    #[inline]
    pub const fn allows_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::TcpUdp)
    }

    /// Returns `true` if 6-byte framed UDP datagrams are enabled for this listener.
    #[inline]
    pub const fn allows_udp(self) -> bool {
        matches!(self, Self::Udp | Self::TcpUdp)
    }

    /// Returns the canonical lowercase string label (`"tcp"`, `"udp"`, or `"tcp_udp"`).
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::TcpUdp => "tcp_udp",
        }
    }
}

/// Authority scope required for a peer to access a configured share.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShareScope {
    /// Accessible to all active, non-revoked members of the pen (`<share>--<pen>.<apex>`).
    RootPen,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Strictly local-only upstream backend definition for an HTTPS web or confined folder share.
///
/// Never accepted from remote Layer-0 or Layer-1 authority payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpstreamTarget {
    /// Plain HTTP reverse proxy target (e.g. `http://127.0.0.1:8080`).
    Http { url: Url },
    /// HTTPS reverse proxy target (e.g. `https://192.168.1.10:8006`) with optional SPKI pin.
    Https {
        url: Url,
        /// Optional SPKI SHA-256 pin (`64` hex chars or `"sha256:<64-hex>"`) for self-signed HTTPS.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tls_pin: Option<String>,
    },
    /// Local Unix domain socket upstream (default in 3-container sealed sidecar mode).
    UnixSocket {
        path: PathBuf,
        /// Filesystem permission mode expected for the socket parent directory.
        #[serde(default)]
        access_mode: UnixSocketAccessMode,
        /// `SO_PEERCRED` peer credential verification policy for the bridge/app socket.
        #[serde(default)]
        peer_cred_policy: UnixPeerCredPolicy,
    },
    /// Confined static folder served via `cap-std` (never follows symlinks outside root).
    /// Always runs in opinionated safe-browsing mode (serves `index.html` else listing;
    /// `.html`/`.svg` inline under `STATIC_SITE_SANDBOX_CSP`, `.xml`/`.js`/`.mjs` as attachment
    /// under `STATIC_SITE_SANDBOX_CSP`, safe media/PDF/text inline).
    StaticFolder { root_dir: PathBuf },
}

/// Complete local configuration for one HTTPS web or folder share hosted by `hogman-hostd`.
///
/// Opinionated `v0.2.15` security invariants applied unconditionally by `HttpProxyServer`:
/// - `X-Hogman-*` / `X_Hogman_*` and untrusted proxy/auth headers are ALWAYS stripped on ingress.
/// - Verified identity headers are ALWAYS injected for loopback HTTP/HTTPS and Unix-socket
///   upstreams, and NEVER injected for LAN IP upstreams.
/// - Trusted `X-Forwarded-Proto: https` and `X-Forwarded-Host: <fqdn>` are ALWAYS injected.
/// - Wider-domain `Set-Cookie` and obsolete `Set-Cookie2` are ALWAYS stripped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareConfig {
    /// Canonical lowercase V2 FQDN (`<share>--<pen>.<apex>`).
    pub fqdn: String,
    /// Authority scope enforced by `AclController` before dispatching any stream/request.
    pub scope: ShareScope,
    /// Strictly local upstream target.
    pub target: UpstreamTarget,
    /// Host-local direct-P2P-only enforcement for Web and Folder shares (default `false`).
    /// Never published in `SignedHostShares`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub direct_only: bool,
}

impl ShareConfig {
    /// Parses and validates this share's FQDN, scope consistency, and local target invariants.
    pub fn validate(&self, pen_apex: &str, policy: &UpstreamPolicy) -> Result<ShareFqdn> {
        let parsed = ShareFqdn::parse(&self.fqdn, pen_apex).map_err(|err| {
            HostdError::Config(format!("invalid share FQDN {:?}: {err}", self.fqdn))
        })?;

        validate_upstream_target(&self.target, policy)?;
        Ok(parsed)
    }
}

/// Validates a single local [`UpstreamTarget`] against SSRF & sidecar invariants.
pub fn validate_upstream_target(target: &UpstreamTarget, policy: &UpstreamPolicy) -> Result<()> {
    match target {
        UpstreamTarget::Http { url } => {
            if url.scheme() != "http" {
                return Err(HostdError::Config(format!(
                    "Http target must use http:// scheme, got {}",
                    url.scheme()
                )));
            }
            validate_http_like_url(url, policy)?;
        }
        UpstreamTarget::Https { url, tls_pin } => {
            if url.scheme() != "https" {
                return Err(HostdError::Config(format!(
                    "Https target must use https:// scheme, got {}",
                    url.scheme()
                )));
            }
            validate_http_like_url(url, policy)?;
            if let Some(pin) = tls_pin {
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
        UpstreamTarget::StaticFolder { root_dir } => {
            if root_dir.as_os_str().is_empty() {
                return Err(HostdError::Config(
                    "StaticFolder root_dir must not be empty".to_owned(),
                ));
            }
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

/// Parses a 64-character hex SHA-256 SPKI fingerprint (with optional case-insensitive
/// `"sha256:"` prefix) into a 32-byte digest.
pub fn parse_spki_sha256_pin(hex_pin: &str) -> Result<[u8; 32]> {
    let trimmed = hex_pin.trim();
    let raw_hex = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
        &trimmed[7..]
    } else {
        trimmed
    };
    if raw_hex.len() != 64 {
        return Err(HostdError::Config(format!(
            "tls_pin must be 64 hex chars (optionally prefixed with 'sha256:'), got {} hex chars",
            raw_hex.len()
        )));
    }
    let decoded = hex::decode(raw_hex)
        .map_err(|err| HostdError::Config(format!("invalid hex in tls_pin: {err}")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}
