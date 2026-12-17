//! Authenticated `CONNECT`-only loopback corporate proxy forwarder for Hogman V2.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.4):
//! - Never uses `iroh`'s `.proxy_from_env()`; instead exposes a local loopback proxy URL
//!   `http://hogman:<hex64>@127.0.0.1:<ephemeral>` backed by a 256-bit in-memory secret.
//! - Verifies `Proxy-Authorization: Basic ...` in constant time (`subtle::ConstantTimeEq`)
//!   and always strips the loopback auth header before forwarding upstream.
//! - Strict allowlist: accepts ONLY `CONNECT <configured_relay_host>:443`. Rejects all
//!   plain HTTP methods (`GET`, `POST`, etc.), all non-443 ports, all IP literals
//!   (IPv4/IPv6/numeric), loopback, RFC 1918, link-local/IMDS, and non-configured hosts.
//! - Enforces a hard concurrent socket cap (`<= 64`).
//! - Supports optional upstream explicit HTTP/Basic corporate proxy + `NO_PROXY` bypass,
//!   plus a clean [`UpstreamConnector`] extension seam for V2.1 `407` NTLM/PAC/SOCKS5.
//! - Custom `Debug` implementations mask every secret and proxy credential.

mod auth;
mod connector;
mod forwarder;
mod policy;

#[cfg(test)]
mod tests;

pub use auth::{LOOPBACK_PROXY_USERNAME, ProxySecret};
#[cfg(test)]
use auth::base64_encode;
pub(crate) use auth::basic_proxy_auth_header_from_url;
pub use connector::{
    BoxedTunnelStream, DirectTcpConnector, HttpUpstreamProxyConnector, TunnelIo,
    UpstreamConnectError, UpstreamConnector, UpstreamProxyConfig,
};
pub use forwarder::{LoopbackProxyConfig, LoopbackProxyForwarder, MAX_LOOPBACK_PROXY_SOCKETS};
pub use policy::{
    ALLOWED_CONNECT_PORT, is_forbidden_ip, normalize_and_validate_allowlist, should_bypass_proxy,
    validate_connect_target, validate_relay_hostname,
};
