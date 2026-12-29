//! Transport abstraction layer over `iroh` and `noq` for Hogman V2:
//! lazy per-active-pen `iroh::Endpoint` lifecycle, authenticated loopback
//! `CONNECT`-only corporate proxy forwarder, authoritative relay-URL sync,
//! and dedicated `ALPN_GAME` direct-only barrier + 6-byte UDP framer.

#![forbid(unsafe_code)]

use std::sync::Once;

use thiserror::Error;
use url::Url;

pub mod cert_status;
pub mod endpoint;
pub mod game;
pub mod preamble;
pub mod proxy;
pub mod send;
pub mod stream;
pub mod target_validation;
pub mod transport;
pub mod webhook_validation;

pub use cert_status::{
    CERT_STATUS_FALLBACK_ERROR_MESSAGE, CERT_STATUS_FILE_VERSION, CertStatusFile,
    CertStatusVersionError, MAX_CERT_STATUS_ERROR_CHARS, MAX_CERT_STATUS_FILE_BYTES,
    ShareCertStatus, compute_retry_wait_minutes, default_cert_status_path,
    sanitize_cert_status_error, sanitize_rate_limit_scope,
};
pub use hogman_dag::{ALPN_GAME, ALPN_SEND, ALPN_STREAM, ALPN_WEB, PROTOCOL_VERSION};
pub use stream::validate_stream_service_slug;
#[cfg(unix)]
pub use target_validation::SENSITIVE_SYSTEM_DIRS;
pub use target_validation::{
    GAME_PORT_DENYLIST, GAME_PORT_MIN, TargetValidationError, TargetValidationPolicy,
    UpstreamPolicy, WINDOWS_SENSITIVE_SYSTEM_DIRS, check_forbidden_self_target,
    is_blocked_metadata_hostname, is_denied_game_port, is_private_lan_ip,
    is_unconditionally_blocked_ip, normalize_win_path_for_policy, unmap_ip,
    validate_folder_path_policy, validate_folder_target, validate_game_backend_addr,
    validate_game_port, validate_game_target, validate_resolved_addrs, validate_target_ip,
    validate_upstream_hostname, validate_upstream_ip, validate_web_target,
    validate_windows_folder_path_policy_str,
};
pub use webhook_validation::{
    validate_public_webhook_ip, validate_resolved_public_webhook_addrs, validate_webhook_url,
};

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Fixed 6-byte UDP fragment header: `[u32 msg_id (BE)][u8 idx][u8 total]`.
pub const UDP_FRAME_HEADER_LEN: usize = 6;

/// Maximum fragment count per app-level UDP datagram (`<= 18 KiB`).
pub const UDP_FRAME_MAX_FRAGMENTS: u8 = 16;

/// Upper bound on payload bytes per UDP fragment (`min(mds - 6, 1140)`).
pub const UDP_FRAME_MAX_CHUNK: usize = 1140;

/// Maximum reassembled UDP datagram payload size (`16 * 1140 = 18,240 B <= 18 KiB`).
pub const UDP_FRAME_MAX_PAYLOAD: usize = (UDP_FRAME_MAX_FRAGMENTS as usize) * UDP_FRAME_MAX_CHUNK;

/// Structured classification for relay preflight `/ping` failures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PreflightError {
    #[error("corporate proxy {proxy_host} requires authentication (HTTP 407)")]
    ProxyAuthRequired {
        proxy_host: String,
        authenticate_headers: Vec<String>,
    },

    #[error("corporate proxy {proxy_host} rejected CONNECT tunnel with HTTP {status}")]
    ProxyConnectFailed { proxy_host: String, status: u16 },

    #[error("TLS certificate for {relay_host} signed by unknown issuer (corporate SSL inspection?): {detail}")]
    TlsUnknownIssuer { relay_host: String, detail: String },

    #[error("TLS handshake with {relay_host} failed: {detail}")]
    TlsHandshakeFailed { relay_host: String, detail: String },

    #[error("network dial to {host} failed: {detail}")]
    ConnectFailed { host: String, detail: String },

    #[error("relay {relay_host} returned unexpected HTTP {status} on /ping")]
    UnexpectedStatus { relay_host: String, status: u16 },

    #[error("invalid relay or proxy URL: {0}")]
    InvalidUrl(String),

    #[error("preflight /ping timed out")]
    Timeout,
}

/// Top-level transport error type for `hogman-net`.
#[derive(Debug, Error)]
pub enum NetError {
    #[error(
        "direct-only path barrier timed out without a direct UDP/IP peer path (zero bytes relayed; firewall or symmetric NAT may be blocking holepunching — retry with --verbose for path diagnostics)"
    )]
    DirectPathRequired,

    #[error(
        "QUIC relay/bootstrap handshake timed out before connection established (peer may be offline, unreachable via relay, or blocked by firewall/NAT — retry with --verbose for handshake diagnostics)"
    )]
    HandshakeTimeout,

    #[error("peer is not accepting file transfers right now (ALPN_SEND disabled or refused)")]
    SendDisabledByPeer,

    #[error("relay policy rejected configuration: {0}")]
    RelayPolicy(String),

    #[error("proxy forwarder error: {0}")]
    Proxy(String),

    #[error("endpoint error: {0}")]
    Endpoint(String),

    #[error("connection error: {0}")]
    Connection(String),

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("UDP framing error: {0}")]
    Framing(String),

    #[error("{0}")]
    InvalidSlug(String),

    #[error("preflight diagnostic failed: {0}")]
    Preflight(#[from] PreflightError),

    #[error("pen endpoint revoked by relay: {reason}")]
    Revoked { reason: String },

    #[error("transport endpoint or connection is closed")]
    Closed,

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, NetError>;

/// Ensures `rustls` has the process-wide `aws-lc-rs` crypto provider installed.
pub fn ensure_crypto_provider() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Returns a redacted display representation of a URL that never exposes any
/// embedded username/password credentials.
pub fn redact_url(url: &Url) -> String {
    let mut sanitized = url.clone();
    if sanitized.password().is_some() {
        let _ = sanitized.set_password(Some("<redacted>"));
    }
    if !sanitized.username().is_empty() {
        let _ = sanitized.set_username("<redacted>");
    }
    sanitized.into()
}
