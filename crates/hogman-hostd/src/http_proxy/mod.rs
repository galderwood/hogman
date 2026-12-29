//! Triple-Lock HTTPS & `wss://` reverse proxy for `hogman-hostd`.
//!
//! Security contracts (V2 Blueprint Section 4.3.3 & Gate 3):
//! - Per-share single-SAN TLS termination (`rustls` + `aws-lc-rs`, SNI-selected from
//!   [`ShareCertResolver`], rejecting missing/unknown SNI during ClientHello).
//! - RFC 9113 strict Triple-Lock:
//!   `stream_target_fqdn == tls_sni == http_host == http2_authority`
//!   (rejects mismatches with `421 Misdirected Request`; rejects missing/duplicate
//!   `Host` headers with `400 Bad Request`).
//! - Pre-PSL Cookie-Tossing Guard: inspects every upstream `Set-Cookie` header (and
//!   unconditionally strips `Set-Cookie2`); strips or rejects any `Set-Cookie` whose
//!   `Domain=` attribute is wider than or different from the exact share FQDN.
//! - Response hardening: emits `Origin-Agent-Cluster: ?1` on every response and NEVER
//!   emits `Strict-Transport-Security` containing `includeSubDomains` or `preload`.
//! - Hard resource ceilings: per-peer concurrent stream cap, per-share concurrent
//!   request cap, `5 s` TLS handshake timeout, and `10 s` HTTP header read timeout
//!   (configured with `hyper_util::rt::TokioTimer`).
//! - Full HTTP/1.1 `Upgrade: websocket` (`wss://`) support transferring per-peer
//!   and per-share semaphore permits + [`crate::acl::SessionCancellationGuard`] into the upgraded
//!   bidirectional copy task so a live Root-Pen kick tears down active
//!   WebSockets immediately and fires `iroh` `send.reset()` / `recv.stop()`.

mod forward;
mod headers;
mod path_ctx;
mod server;
mod stream;
mod tls;
mod websocket;

#[cfg(test)]
mod tests;

pub use hogman_net::preamble::{WEB_STREAM_PREAMBLE_MAGIC, WebStreamPreamble};

pub(crate) use headers::strip_hop_by_hop_headers;
pub use headers::{
    DIRECT_ONLY_503_BODY, TripleLockError, enforce_set_cookie_guard, harden_response_headers,
    is_set_cookie_domain_safe, loopback_http_url, verify_triple_lock,
};
pub(crate) use path_ctx::WebConnectionPathContext;
pub use server::{
    DEFAULT_MAX_H2_CONCURRENT_STREAMS, HttpProxyConfig, HttpProxyServer, PreparedHttpShareTable,
};
pub use stream::{CancellableIrohBiStream, CancellableStream, StreamResetHook};
pub use tls::{ShareCertResolver, build_tls_acceptor, spki_sha256_hex};
