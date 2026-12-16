//! Hogman V2 C-ABI mobile library (`libhogman.a` for iOS 17.0+, `libhogman.so`
//! 16 KiB-aligned for Android) powering V2.0 VPN-free per-`(pen_id, subpen_id)`
//! `WKWebView` and Android `WebView` isolation.

use std::ffi::{CStr, c_char};
use thiserror::Error;

/// Crate semantic version.
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Null-terminated static version string exposed across the C ABI.
const CRATE_VERSION_CSTR: &CStr = match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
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

    #[error("invalid FFI argument: {0}")]
    InvalidArgument(String),
}

pub type Result<T> = std::result::Result<T, MobileError>;

/// Returns the Hogman V2 protocol version (`2`).
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn hogman_v2_protocol_version() -> u16 {
    hogman_dag::PROTOCOL_VERSION
}

/// Returns a pointer to a static null-terminated UTF-8 crate version string.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn hogman_v2_version() -> *const c_char {
    CRATE_VERSION_CSTR.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_version_symbols_are_valid() {
        assert_eq!(hogman_v2_protocol_version(), 2);
        #[allow(unsafe_code)]
        let cstr = unsafe { CStr::from_ptr(hogman_v2_version()) };
        assert_eq!(cstr.to_str().expect("valid utf-8"), CRATE_VERSION);
    }
}
