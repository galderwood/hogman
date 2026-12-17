//! Hogman V2 C-ABI mobile core (`libhogman_mobile.a` / `libhogman.a` for iOS 17.0+,
//! `libhogman_mobile.so` / `libhogman.so` 16 KiB-aligned for Android) powering
//! V2.0 strictly VPN-free per-`(pen_id, subpen_id)` `WKWebView` and Android
//! `WebView` isolation.
//!
//! All `unsafe` code is strictly confined to [`ffi`]; the entire internal runtime
//! and blind `CONNECT` SNI-pinning proxy are safe Rust.

#![deny(unsafe_code)]

use std::ffi::CStr;

use hogman_dag::GroupId;
use thiserror::Error;

pub mod ffi;
pub mod proxy;
pub mod runtime;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Production Hogman V2 dedicated pen apex domain (`p.hogpen.network`).
pub use hogman_dag::DEFAULT_PEN_APEX;

/// Null-terminated static version string exposed across the C ABI.
pub(crate) const CRATE_VERSION_CSTR: &CStr =
    match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
        Ok(s) => s,
        Err(_) => panic!("CARGO_PKG_VERSION must not contain interior NUL bytes"),
    };

/// Top-level error type for `hogman-mobile`.
#[derive(Debug, Error)]
pub enum MobileError {
    #[error("transport error: {0}")]
    Net(#[from] hogman_net::NetError),

    #[error("authority error: {0}")]
    Dag(#[from] hogman_dag::DagError),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("scope not found: {0}")]
    ScopeNotFound(String),

    #[error("pen not found: {0}")]
    PenNotFound(GroupId),

    #[error("scope already active: {0}")]
    ScopeAlreadyExists(String),

    #[error("quarantined: {0}")]
    Quarantined(String),

    #[error("no host route configured for share {0:?}")]
    NoRouteForShare(String),

    #[error("failed to bind loopback proxy on 127.0.0.1:{port}: {source}")]
    BindFailed {
        port: u16,
        #[source]
        source: std::io::Error,
    },

    #[error("runtime error: {0}")]
    Runtime(String),
}

pub type Result<T> = std::result::Result<T, MobileError>;

// Re-export C-ABI symbols and key Rust types at crate root for ergonomic use.
pub use crate::ffi::{
    HOGMAN_ERR_ALREADY_EXISTS, HOGMAN_ERR_AUTHORITY, HOGMAN_ERR_BIND_FAILED, HOGMAN_ERR_INTERNAL,
    HOGMAN_ERR_INVALID_ARG, HOGMAN_ERR_INVALID_JSON, HOGMAN_ERR_INVALID_UTF8, HOGMAN_ERR_NOT_FOUND,
    HOGMAN_ERR_PANIC, HOGMAN_ERR_QUARANTINED, HOGMAN_ERR_TRANSPORT,
    HOGMAN_EVENT_FOREGROUND_RESUMED, HOGMAN_EVENT_PEN_SWITCHED, HOGMAN_EVENT_SCOPE_PORT_CHANGED,
    HOGMAN_EVENT_SCOPE_QUARANTINED, HOGMAN_EVENT_SCOPE_STARTED, HOGMAN_EVENT_SCOPE_STOPPED,
    HOGMAN_FOREGROUND_ALL_SAME_PORT, HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED, HOGMAN_OK,
    HogmanEventCallback, HogmanMobileHandle, hogman_mobile_create,
    hogman_mobile_delete_pen_identity, hogman_mobile_destroy, hogman_mobile_free_string,
    hogman_mobile_get_scope_port, hogman_mobile_on_background, hogman_mobile_on_foreground,
    hogman_mobile_quarantine_pen, hogman_mobile_quarantine_scope,
    hogman_mobile_register_event_cb, hogman_mobile_snapshot_json, hogman_mobile_start_scope, hogman_mobile_stop_scope, hogman_mobile_switch_active_pen,
    hogman_v2_protocol_version, hogman_v2_version,
};
pub use crate::proxy::{
    ALLOWED_CONNECT_PORT, BlindConnectProxy, BoxedUpstreamStream, CLIENT_HELLO_TIMEOUT,
    MAX_CLIENT_HELLO_BYTES, MAX_CLIENT_HELLO_RECORDS, ProxyRejectReason, ProxyUpstreamStream,
    ScopeProxyPolicy, ScopeUpstreamDialer,
};
pub use crate::runtime::{
    AuthorityLogSyncer, AuthoritySyncBatch, AuthorityUpdateOutcome, DEFAULT_WORKER_THREADS,
    ForegroundResumeReport, MAX_WORKER_THREADS, MIN_WORKER_THREADS, MobileEvent,
    MobileEventListener, MobileRuntime, MobileRuntimeConfig, PenGenesisPin, PenIdentitySnapshot,
    PenSwitchResult, PreservedPenIdentity, QuarantineReport, RuntimeSnapshot,
    ScopeForegroundStatus, ScopeSnapshot, ScopeStartConfig, ShareRouteConfig,
};
