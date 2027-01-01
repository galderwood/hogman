//! Lazy per-active-pen `iroh::Endpoint` manager, authoritative relay-URL sync,
//! revocation watcher, and preflight `/ping` diagnostics.
//!
//! Contracts implemented (V2 Blueprint Section 4.2.1):
//! - Builds `iroh::Endpoint` with `presets::Minimal`, `.clear_address_lookup()`,
//!   `RelayMode::Custom(allowed_relays)` (zero public `n0` leakage),
//!   `.min_relay_protocol_version(RelayProtocolVersion::V3)`,
//!   `.ca_tls_config(CaTlsConfig::system().with_extra_roots(extra_roots))`
//!   (explicitly loading `SSL_CERT_FILE` on desktop/server; compiling cleanly on iOS/Android),
//!   and `.net_report_config(https_probes: true, captive_portal_check: false)`.
//! - Authoritative `allowed_relay_urls` reconciliation (`sync_allowed_relays` via
//!   `insert_relay` / `remove_relay`) so Free pens only ever probe their pinned relay.
//! - Revocation monitor watching `endpoint.home_relay_status()` for `auth_denied_reason()`
//!   and invoking a verification callback before shutting down revoked pen endpoints cleanly.
//! - Preflight `/ping` diagnostic helper surfacing `407`, `UnknownIssuer`, and proxy
//!   failures clearly while never exposing raw `proxy_url` credentials.

mod ca;
mod managed;
mod manager;
mod preflight;
mod proxy;

#[cfg(test)]
mod tests;

pub use ca::{CaRootMode, build_ca_tls_config, load_pem_certs_from_file, load_ssl_cert_file_roots};
pub use managed::{ManagedPenEndpoint, PenEndpointConfig, RevocationAction, RevocationVerifier};
pub use manager::PenEndpointManager;
pub use preflight::{PreflightReport, preflight_relay_ping};
pub use proxy::{
    is_loopback_host, is_loopback_url, redact_proxy_url, validate_proxy_url,
    validate_proxy_url_str,
};
