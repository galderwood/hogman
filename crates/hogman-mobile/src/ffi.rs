//! Thin, panic-caught, null-safe C-ABI boundary for `hogman-mobile`.
//!
//! All `unsafe` code in the `hogman-mobile` crate is strictly confined to this
//! module. Every exported symbol catches Rust panics before returning across
//! the FFI boundary and validates pointer nullability, UTF-8 encoding, buffer
//! lengths, and JSON payloads before delegating to the safe [`MobileRuntime`].

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use hogman_dag::GroupId;

use crate::runtime::{
    MobileEvent, MobileEventListener, MobileRuntime, MobileRuntimeConfig, ScopeStartConfig,
};
use crate::{CRATE_VERSION_CSTR, MobileError};

/// Operation succeeded.
pub const HOGMAN_OK: i32 = 0;
/// Invalid or null FFI argument.
pub const HOGMAN_ERR_INVALID_ARG: i32 = -1;
/// Input C string was not valid UTF-8.
pub const HOGMAN_ERR_INVALID_UTF8: i32 = -2;
/// Input JSON payload failed parsing or schema validation.
pub const HOGMAN_ERR_INVALID_JSON: i32 = -3;
/// Referenced scope or pen was not found.
pub const HOGMAN_ERR_NOT_FOUND: i32 = -4;
/// Scope identifier is already active.
pub const HOGMAN_ERR_ALREADY_EXISTS: i32 = -5;
/// Scope or pen is quarantined following revocation.
pub const HOGMAN_ERR_QUARANTINED: i32 = -6;
/// Loopback TCP proxy bind failed.
pub const HOGMAN_ERR_BIND_FAILED: i32 = -7;
/// Underlying `hogman-net` transport failure.
pub const HOGMAN_ERR_TRANSPORT: i32 = -8;
/// Underlying `hogman-dag` validation/authority failure.
pub const HOGMAN_ERR_AUTHORITY: i32 = -9;
/// Internal runtime error.
pub const HOGMAN_ERR_INTERNAL: i32 = -10;
/// Caught Rust panic at the FFI boundary (never unwound into foreign code).
pub const HOGMAN_ERR_PANIC: i32 = -99;

/// Foreground resume flag bit: at least one scope moved to a new loopback port
/// and its `WKWebView` / Android `WebView` must be recreated.
pub const HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED: u32 = 0x01;

/// Foreground resume flag bit: all active scopes successfully rebound their
/// exact previous loopback ports (existing WebViews can stay alive).
pub const HOGMAN_FOREGROUND_ALL_SAME_PORT: u32 = 0x02;

/// Numeric event kind codes passed to [`HogmanEventCallback`].
pub const HOGMAN_EVENT_SCOPE_STARTED: i32 = 1;
pub const HOGMAN_EVENT_SCOPE_STOPPED: i32 = 2;
pub const HOGMAN_EVENT_FOREGROUND_RESUMED: i32 = 3;
pub const HOGMAN_EVENT_SCOPE_PORT_CHANGED: i32 = 4;
pub const HOGMAN_EVENT_SCOPE_QUARANTINED: i32 = 5;
pub const HOGMAN_EVENT_PEN_SWITCHED: i32 = 6;

/// C-ABI event callback invoked on lifecycle, foreground re-bind, pen switch,
/// and quarantine/kick transitions.
///
/// `scope_id` and `payload_json` are borrowed null-terminated UTF-8 strings
/// valid ONLY for the duration of the callback invocation.
pub type HogmanEventCallback = unsafe extern "C" fn(
    event_kind: i32,
    scope_id: *const c_char,
    payload_json: *const c_char,
    user_data: *mut c_void,
);

/// Opaque C-ABI handle owning a [`MobileRuntime`].
#[derive(Debug)]
pub struct HogmanMobileHandle {
    runtime: MobileRuntime,
}

impl HogmanMobileHandle {
    /// Borrows the underlying safe [`MobileRuntime`] (for Rust callers/tests).
    pub fn runtime(&self) -> &MobileRuntime {
        &self.runtime
    }
}

/// Send+Sync wrapper around caller-supplied C event callback + opaque context pointer.
struct CEventListener {
    cb: HogmanEventCallback,
    user_data: usize,
}

// SAFETY: The C caller contract documented in `hogman_mobile.h` requires the
// registered callback and `user_data` pointer to be thread-safe until replaced
// or until `hogman_mobile_destroy` completes.
unsafe impl Send for CEventListener {}
unsafe impl Sync for CEventListener {}

impl fmt::Debug for CEventListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CEventListener").finish_non_exhaustive()
    }
}

impl MobileEventListener for CEventListener {
    fn on_event(&self, event: &MobileEvent) {
        let kind = match event {
            MobileEvent::ScopeStarted { .. } => HOGMAN_EVENT_SCOPE_STARTED,
            MobileEvent::ScopeStopped { .. } => HOGMAN_EVENT_SCOPE_STOPPED,
            MobileEvent::ForegroundResumed { .. } => HOGMAN_EVENT_FOREGROUND_RESUMED,
            MobileEvent::ScopePortChanged { .. } => HOGMAN_EVENT_SCOPE_PORT_CHANGED,
            MobileEvent::ScopeQuarantined { .. } => HOGMAN_EVENT_SCOPE_QUARANTINED,
            MobileEvent::PenSwitched { .. } => HOGMAN_EVENT_PEN_SWITCHED,
        };
        let scope_cstr = to_sanitized_cstring(event.scope_id());
        let payload_str = serde_json::to_string(event).unwrap_or_else(|_| "{}".to_owned());
        let payload_cstr = to_sanitized_cstring(&payload_str);
        let user_data = self.user_data as *mut c_void;

        // SAFETY: `scope_cstr` and `payload_cstr` live for the entire callback call,
        // and `self.cb` + `user_data` were provided by the caller via
        // `hogman_mobile_register_event_cb`.
        unsafe {
            (self.cb)(kind, scope_cstr.as_ptr(), payload_cstr.as_ptr(), user_data);
        }
    }
}

fn to_sanitized_cstring(s: &str) -> CString {
    match CString::new(s) {
        Ok(c) => c,
        Err(_) => {
            let cleaned = s.replace('\0', " ");
            CString::new(cleaned).expect("interior NUL bytes removed")
        }
    }
}

fn map_error(err: &MobileError) -> i32 {
    match err {
        MobileError::InvalidArgument(_) => HOGMAN_ERR_INVALID_ARG,
        MobileError::ScopeNotFound(_) | MobileError::PenNotFound(_) => HOGMAN_ERR_NOT_FOUND,
        MobileError::ScopeAlreadyExists(_) => HOGMAN_ERR_ALREADY_EXISTS,
        MobileError::Quarantined(_) => HOGMAN_ERR_QUARANTINED,
        MobileError::BindFailed { .. } => HOGMAN_ERR_BIND_FAILED,
        MobileError::Net(_) | MobileError::NoRouteForShare(_) => HOGMAN_ERR_TRANSPORT,
        MobileError::Dag(_) => HOGMAN_ERR_AUTHORITY,
        MobileError::Runtime(_) => HOGMAN_ERR_INTERNAL,
    }
}

/// Safely reads a required null-terminated UTF-8 C string.
unsafe fn read_required_cstr<'a>(ptr: *const c_char) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(HOGMAN_ERR_INVALID_ARG);
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().map_err(|_| HOGMAN_ERR_INVALID_UTF8)
}

/// Safely reads an optional null-terminated UTF-8 C string (`NULL` => `Ok(None)`).
unsafe fn read_optional_cstr<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller guarantees `ptr` points to a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str().map(Some).map_err(|_| HOGMAN_ERR_INVALID_UTF8)
}

/// Writes a UTF-8 error message into a caller-supplied C buffer with guaranteed
/// NUL-termination and UTF-8 char-boundary truncation. No-op if `out_err_buf`
/// is NULL or `out_err_len == 0`.
unsafe fn write_err_buf(out_err_buf: *mut c_char, out_err_len: usize, msg: &str) {
    if out_err_buf.is_null() || out_err_len == 0 {
        return;
    }
    let max_bytes = out_err_len - 1;
    let sanitized = msg.replace('\0', " ");
    let mut end = sanitized.len().min(max_bytes);
    while end > 0 && !sanitized.is_char_boundary(end) {
        end -= 1;
    }
    let dst = out_err_buf.cast::<u8>();
    // SAFETY: Caller guarantees `out_err_buf` has capacity for at least `out_err_len`
    // writable bytes and `end < out_err_len`.
    unsafe {
        std::ptr::copy_nonoverlapping(sanitized.as_bytes().as_ptr(), dst, end);
        *dst.add(end) = 0;
    }
}

/// Returns the Hogman V2 protocol version (`2`).
#[unsafe(no_mangle)]
pub extern "C" fn hogman_v2_protocol_version() -> u16 {
    hogman_dag::PROTOCOL_VERSION
}

/// Returns a pointer to a static null-terminated UTF-8 crate version string.
#[unsafe(no_mangle)]
pub extern "C" fn hogman_v2_version() -> *const c_char {
    CRATE_VERSION_CSTR.as_ptr()
}

/// Creates a new Hogman V2 mobile runtime handle.
///
/// - `config_json`: optional JSON [`MobileRuntimeConfig`] (`NULL` selects the
///   default 2-worker low-memory profile matching Gate 1).
/// - `out_err_buf` / `out_err_len`: optional caller buffer for error messages.
///
/// Returns `NULL` on error. On success, the caller owns the handle and MUST
/// eventually release it via [`hogman_mobile_destroy`].
///
/// # Safety
/// Any non-null pointer passed must satisfy the C preconditions in `hogman_mobile.h`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_create(
    config_json: *const c_char,
    out_err_buf: *mut c_char,
    out_err_len: usize,
) -> *mut HogmanMobileHandle {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cfg = match unsafe { read_optional_cstr(config_json) } {
            Ok(None) => MobileRuntimeConfig::default(),
            Ok(Some(json_str)) => match serde_json::from_str::<MobileRuntimeConfig>(json_str) {
                Ok(parsed) => parsed,
                Err(err) => {
                    unsafe {
                        write_err_buf(
                            out_err_buf,
                            out_err_len,
                            &format!("invalid config JSON: {err}"),
                        )
                    };
                    return std::ptr::null_mut();
                }
            },
            Err(_) => {
                unsafe {
                    write_err_buf(out_err_buf, out_err_len, "config_json is not valid UTF-8")
                };
                return std::ptr::null_mut();
            }
        };

        match MobileRuntime::new(cfg) {
            Ok(runtime) => Box::into_raw(Box::new(HogmanMobileHandle { runtime })),
            Err(err) => {
                unsafe { write_err_buf(out_err_buf, out_err_len, &err.to_string()) };
                std::ptr::null_mut()
            }
        }
    }));

    match result {
        Ok(ptr) => ptr,
        Err(_) => {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "internal panic in hogman_mobile_create",
                )
            };
            std::ptr::null_mut()
        }
    }
}

/// Destroys a handle created by [`hogman_mobile_create`], cleanly shutting down
/// all active loopback listeners and per-pen `iroh` endpoints.
///
/// Safe no-op when `handle` is `NULL`.
///
/// # Safety
/// `handle` must be `NULL` or a live pointer previously returned by
/// [`hogman_mobile_create`] that has not already been destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_destroy(handle: *mut HogmanMobileHandle) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller transfers exclusive ownership of a valid handle created by Box::into_raw.
        let boxed = unsafe { Box::from_raw(handle) };
        drop(boxed);
    }));
}

/// Starts a per-pen loopback blind `CONNECT` proxy scope and
/// lazily activates the pen's `iroh` endpoint.
///
/// Writes the bound loopback TCP port (`127.0.0.1:<port>`) to `*out_port` and
/// returns `HOGMAN_OK` (`0`) on success, or a negative `HOGMAN_ERR_*` code.
///
/// # Safety
/// `handle` must be valid, `json_config` must be a valid NUL-terminated UTF-8 string,
/// `out_port` must be a valid writable pointer, and `out_err_buf` (if non-null)
/// must have capacity `out_err_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_start_scope(
    handle: *mut HogmanMobileHandle,
    json_config: *const c_char,
    out_port: *mut u16,
    out_err_buf: *mut c_char,
    out_err_len: usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_port.is_null() {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "handle and out_port must be non-null",
                )
            };
            return HOGMAN_ERR_INVALID_ARG;
        }
        let json_str = match unsafe { read_required_cstr(json_config) } {
            Ok(s) => s,
            Err(code) => {
                let msg = if code == HOGMAN_ERR_INVALID_UTF8 {
                    "json_config is not valid UTF-8"
                } else {
                    "json_config must be non-null"
                };
                unsafe { write_err_buf(out_err_buf, out_err_len, msg) };
                return code;
            }
        };
        let config: ScopeStartConfig = match serde_json::from_str(json_str) {
            Ok(cfg) => cfg,
            Err(err) => {
                unsafe {
                    write_err_buf(
                        out_err_buf,
                        out_err_len,
                        &format!("invalid scope JSON: {err}"),
                    )
                };
                return HOGMAN_ERR_INVALID_JSON;
            }
        };

        // SAFETY: `handle` was verified non-null and points to a live HogmanMobileHandle.
        let rt = unsafe { &(*handle).runtime };
        match rt.start_scope(config) {
            Ok((_scope_id, port)) => {
                // SAFETY: `out_port` was verified non-null and writable.
                unsafe { *out_port = port };
                HOGMAN_OK
            }
            Err(err) => {
                let code = map_error(&err);
                unsafe { write_err_buf(out_err_buf, out_err_len, &err.to_string()) };
                code
            }
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "internal panic in hogman_mobile_start_scope",
                )
            };
            HOGMAN_ERR_PANIC
        }
    }
}

/// Stops an active scope and awaits complete loopback listener teardown.
///
/// # Safety
/// `handle` must be a live handle and `scope_id` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_stop_scope(
    handle: *mut HogmanMobileHandle,
    scope_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        let scope_str = match unsafe { read_required_cstr(scope_id) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.stop_scope(scope_str) {
            Ok(_port) => HOGMAN_OK,
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Suspends active loopback listeners when the app enters background, keeping
/// each scope's previous port recorded for same-port foreground resume.
///
/// # Safety
/// `handle` must be a live handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_on_background(handle: *mut HogmanMobileHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.on_background() {
            Ok(_) => HOGMAN_OK,
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Handles app foreground resume (`sceneWillEnterForeground`):
/// attempts exact same-port loopback re-bind for every active scope (allocating a
/// fresh ephemeral port if unclaimable) and triggers `iroh` `network_change()` on
/// all active pen endpoints.
///
/// If `out_recreate_flags` is non-null, writes a bitmask of
/// `HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED` (`0x01`) and
/// `HOGMAN_FOREGROUND_ALL_SAME_PORT` (`0x02`).
///
/// # Safety
/// `handle` must be a live handle; `out_recreate_flags` may be `NULL` or a valid writable `u32` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_on_foreground(
    handle: *mut HogmanMobileHandle,
    out_recreate_flags: *mut u32,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.on_foreground() {
            Ok(report) => {
                let mut flags: u32 = 0;
                if report.any_webview_recreate_required {
                    flags |= HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED;
                } else if !report.scopes.is_empty() {
                    flags |= HOGMAN_FOREGROUND_ALL_SAME_PORT;
                }
                if !out_recreate_flags.is_null() {
                    // SAFETY: `out_recreate_flags` was verified non-null and writable.
                    unsafe { *out_recreate_flags = flags };
                }
                HOGMAN_OK
            }
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Serialized Android pen switch (`MULTI_PROFILE` + `PROXY_OVERRIDE_REVERSE_BYPASS`):
/// stops `from_scope_id` (or all currently active scopes when `from_scope_id` is `NULL`),
/// awaits full loopback port & endpoint teardown, and ONLY THEN starts and exposes
/// the target pen scope configured by `to_json_config`.
///
/// # Safety
/// `handle`, `to_json_config`, and `out_port` must be valid non-null pointers.
/// `from_scope_id` and `out_err_buf` may be `NULL`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_switch_active_pen(
    handle: *mut HogmanMobileHandle,
    from_scope_id: *const c_char,
    to_json_config: *const c_char,
    out_port: *mut u16,
    out_err_buf: *mut c_char,
    out_err_len: usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_port.is_null() {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "handle and out_port must be non-null",
                )
            };
            return HOGMAN_ERR_INVALID_ARG;
        }
        let from_opt = match unsafe { read_optional_cstr(from_scope_id) } {
            Ok(v) => v,
            Err(code) => {
                unsafe {
                    write_err_buf(out_err_buf, out_err_len, "from_scope_id is not valid UTF-8")
                };
                return code;
            }
        };
        let to_json_str = match unsafe { read_required_cstr(to_json_config) } {
            Ok(s) => s,
            Err(code) => {
                let msg = if code == HOGMAN_ERR_INVALID_UTF8 {
                    "to_json_config is not valid UTF-8"
                } else {
                    "to_json_config must be non-null"
                };
                unsafe { write_err_buf(out_err_buf, out_err_len, msg) };
                return code;
            }
        };
        let to_config: ScopeStartConfig = match serde_json::from_str(to_json_str) {
            Ok(cfg) => cfg,
            Err(err) => {
                unsafe {
                    write_err_buf(
                        out_err_buf,
                        out_err_len,
                        &format!("invalid target scope JSON: {err}"),
                    )
                };
                return HOGMAN_ERR_INVALID_JSON;
            }
        };

        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.switch_active_pen(from_opt, to_config) {
            Ok(switched) => {
                // SAFETY: `out_port` was verified non-null and writable.
                unsafe { *out_port = switched.active_port };
                HOGMAN_OK
            }
            Err(err) => {
                let code = map_error(&err);
                unsafe { write_err_buf(out_err_buf, out_err_len, &err.to_string()) };
                code
            }
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "internal panic in hogman_mobile_switch_active_pen",
                )
            };
            HOGMAN_ERR_PANIC
        }
    }
}

/// Immediately transitions `scope_id` into Quarantined state (remote kick):
/// tears down affected loopback listener(s), zeroizes in-memory
/// `GMK`, fires the registered event callback (`HOGMAN_EVENT_SCOPE_QUARANTINED`)
/// so Swift/Kotlin destroys live WebViews and purges data stores, while preserving
/// the pen identity keypair and `pk_recovery` pin until explicit user deletion.
///
/// # Safety
/// `handle` must be a live handle and `scope_id` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_quarantine_scope(
    handle: *mut HogmanMobileHandle,
    scope_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        let scope_str = match unsafe { read_required_cstr(scope_id) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.on_revoked(scope_str, "revoked") {
            Ok(_) => HOGMAN_OK,
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Immediately transitions an entire pen (identified by 64-character hex `pen_id_hex`)
/// into Quarantined state, even if no scope is currently active:
/// tears down all affected loopback listeners and the pen's
/// `iroh` endpoint, explicitly zeroizes in-memory `GMK`s, fires quarantine event
/// callbacks, and preserves the pen identity keypair + `pk_recovery` pin until
/// explicit user deletion.
///
/// # Safety
/// `handle` must be a live handle, `pen_id_hex` must be a valid NUL-terminated
/// UTF-8 hex string, and `out_err_buf` (if non-null) must have capacity `out_err_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_quarantine_pen(
    handle: *mut HogmanMobileHandle,
    pen_id_hex: *const c_char,
    out_err_buf: *mut c_char,
    out_err_len: usize,
) -> i32 {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            unsafe { write_err_buf(out_err_buf, out_err_len, "handle must be non-null") };
            return HOGMAN_ERR_INVALID_ARG;
        }
        let hex_str = match unsafe { read_required_cstr(pen_id_hex) } {
            Ok(s) => s,
            Err(code) => {
                let msg = if code == HOGMAN_ERR_INVALID_UTF8 {
                    "pen_id_hex is not valid UTF-8"
                } else {
                    "pen_id_hex must be non-null"
                };
                unsafe { write_err_buf(out_err_buf, out_err_len, msg) };
                return code;
            }
        };
        let pen_id = match GroupId::from_hex(hex_str) {
            Ok(id) => id,
            Err(err) => {
                unsafe {
                    write_err_buf(
                        out_err_buf,
                        out_err_len,
                        &format!("invalid pen_id_hex: {err}"),
                    )
                };
                return HOGMAN_ERR_INVALID_ARG;
            }
        };
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.on_revoked_pen(pen_id, "revoked") {
            Ok(_) => HOGMAN_OK,
            Err(err) => {
                let code = map_error(&err);
                unsafe { write_err_buf(out_err_buf, out_err_len, &err.to_string()) };
                code
            }
        }
    }));

    match result {
        Ok(code) => code,
        Err(_) => {
            unsafe {
                write_err_buf(
                    out_err_buf,
                    out_err_len,
                    "internal panic in hogman_mobile_quarantine_pen",
                )
            };
            HOGMAN_ERR_PANIC
        }
    }
}

/// Registers (or clears when `cb` is `NULL`) the native lifecycle and quarantine
/// event callback, blocking until all in-flight invocations of any previously
/// registered callback have returned.
///
/// # Safety
/// `handle` must be a live handle. If `cb` is non-null, `cb` and `user_data` must
/// remain valid and thread-safe until unregistered (via a subsequent
/// `hogman_mobile_register_event_cb` call) or until `hogman_mobile_destroy` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_register_event_cb(
    handle: *mut HogmanMobileHandle,
    cb: Option<HogmanEventCallback>,
    user_data: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        let listener: Option<Arc<dyn MobileEventListener>> = cb.map(|func| {
            Arc::new(CEventListener {
                cb: func,
                user_data: user_data as usize,
            }) as Arc<dyn MobileEventListener>
        });
        rt.register_event_listener(listener);
        HOGMAN_OK
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Queries the current loopback port bound to an active non-quarantined `scope_id`.
///
/// # Safety
/// `handle`, `scope_id`, and `out_port` must be valid non-null pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_get_scope_port(
    handle: *mut HogmanMobileHandle,
    scope_id: *const c_char,
    out_port: *mut u16,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || out_port.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        let scope_str = match unsafe { read_required_cstr(scope_id) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.get_scope_port(scope_str) {
            Ok(port) => {
                // SAFETY: `out_port` was verified non-null and writable.
                unsafe { *out_port = port };
                HOGMAN_OK
            }
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Returns a heap-allocated null-terminated JSON snapshot of active/quarantined
/// scopes and preserved pen identities (public keys only; zero secrets).
///
/// Caller MUST release the returned pointer using [`hogman_mobile_free_string`].
/// Returns `NULL` on error or if `handle` is `NULL`.
///
/// # Safety
/// `handle` must be a live handle (or `NULL`, in which case `NULL` is returned).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_snapshot_json(
    handle: *mut HogmanMobileHandle,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return std::ptr::null_mut();
        }
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        let snapshot = rt.snapshot();
        let Ok(json) = serde_json::to_string(&snapshot) else {
            return std::ptr::null_mut();
        };
        to_sanitized_cstring(&json).into_raw()
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin
/// (called ONLY upon explicit user removal of a pen).
///
/// # Safety
/// `handle` must be a live handle and `pen_id_hex` must be a 64-char hex NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_delete_pen_identity(
    handle: *mut HogmanMobileHandle,
    pen_id_hex: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return HOGMAN_ERR_INVALID_ARG;
        }
        let hex_str = match unsafe { read_required_cstr(pen_id_hex) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Ok(pen_id) = GroupId::from_hex(hex_str) else {
            return HOGMAN_ERR_INVALID_ARG;
        };
        // SAFETY: `handle` was verified non-null.
        let rt = unsafe { &(*handle).runtime };
        match rt.delete_pen_identity(pen_id) {
            Ok(true) => HOGMAN_OK,
            Ok(false) => HOGMAN_ERR_NOT_FOUND,
            Err(err) => map_error(&err),
        }
    }))
    .unwrap_or(HOGMAN_ERR_PANIC)
}

/// Frees a heap-allocated string returned by `hogman-mobile` (e.g.
/// [`hogman_mobile_snapshot_json`]).
///
/// Safe no-op when `ptr` is `NULL`.
///
/// # Safety
/// `ptr` must be `NULL` or a pointer returned by a `hogman_mobile_*` function
/// documented to be freed with `hogman_mobile_free_string`, and must not be freed twice.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hogman_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller returns ownership of a CString previously handed out via `CString::into_raw`.
        let cstr = unsafe { CString::from_raw(ptr) };
        drop(cstr);
    }));
}
