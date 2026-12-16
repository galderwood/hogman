//! C-ABI integration tests exercising all exported `hogman_mobile_*` symbols,
//! panic safety, null-pointer / bad-JSON / invalid-UTF-8 checks, same-port
//! foreground resume, Android serialized pen switch, and quarantine callback.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::{TcpListener, TcpStream};
use std::ptr;
use std::sync::Mutex;

use hogman_dag::{Ed25519SecretKey, Gmk, GroupId};
use hogman_mobile::{
    CRATE_VERSION, HOGMAN_ERR_ALREADY_EXISTS, HOGMAN_ERR_INVALID_ARG, HOGMAN_ERR_INVALID_JSON,
    HOGMAN_ERR_INVALID_UTF8, HOGMAN_ERR_NOT_FOUND, HOGMAN_ERR_QUARANTINED,
    HOGMAN_EVENT_FOREGROUND_RESUMED, HOGMAN_EVENT_PEN_SWITCHED, HOGMAN_EVENT_SCOPE_PORT_CHANGED,
    HOGMAN_EVENT_SCOPE_QUARANTINED, HOGMAN_EVENT_SCOPE_STARTED, HOGMAN_EVENT_SCOPE_STOPPED,
    HOGMAN_FOREGROUND_ALL_SAME_PORT, HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED, HOGMAN_OK,
    RuntimeSnapshot, hogman_mobile_create, hogman_mobile_delete_pen_identity,
    hogman_mobile_destroy, hogman_mobile_free_string, hogman_mobile_get_scope_port,
    hogman_mobile_on_background, hogman_mobile_on_foreground, hogman_mobile_quarantine_scope,
    hogman_mobile_register_event_cb, hogman_mobile_snapshot_json, hogman_mobile_start_scope,
    hogman_mobile_stop_scope, hogman_mobile_switch_active_pen, hogman_v2_protocol_version,
    hogman_v2_version,
};

#[derive(Debug, Default)]
struct CapturedEvent {
    kind: i32,
    scope_id: String,
    payload_json: String,
}

struct EventCollector {
    events: Mutex<Vec<CapturedEvent>>,
}

unsafe extern "C" fn test_event_cb(
    event_kind: i32,
    scope_id: *const c_char,
    payload_json: *const c_char,
    user_data: *mut c_void,
) {
    assert!(!user_data.is_null());
    let collector = unsafe { &*(user_data as *const EventCollector) };
    let scope_str = unsafe { CStr::from_ptr(scope_id) }
        .to_str()
        .expect("utf8 scope_id")
        .to_owned();
    let payload_str = unsafe { CStr::from_ptr(payload_json) }
        .to_str()
        .expect("utf8 payload")
        .to_owned();
    collector.events.lock().expect("lock").push(CapturedEvent {
        kind: event_kind,
        scope_id: scope_str,
        payload_json: payload_str,
    });
}

fn build_scope_json(pen_id: GroupId, pen_slug: &str, scope_id: Option<&str>) -> CString {
    let sk = Ed25519SecretKey::generate().expect("sk");
    let rec = Ed25519SecretKey::generate().expect("rec");
    let gmk = Gmk::generate().expect("gmk");
    let value = serde_json::json!({
        "scope_id": scope_id,
        "pen_id": pen_id.to_hex(),
        "pen_slug": pen_slug,
        "pen_apex": "pens.example",
        "transport_secret_key_hex": hex::encode(sk.as_bytes()),
        "pk_recovery": rec.public_key().to_hex(),
        "gmk_hex": hex::encode(gmk.as_bytes()),
        "allow_relay_disabled": true
    });
    CString::new(value.to_string()).expect("cstring")
}

fn read_err_buf(buf: &[c_char]) -> String {
    unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_str()
        .expect("err buf must be valid UTF-8")
        .to_owned()
}

#[test]
fn ffi_version_and_null_safety_checks() {
    assert_eq!(hogman_v2_protocol_version(), 2);
    let ver = unsafe { CStr::from_ptr(hogman_v2_version()) }
        .to_str()
        .expect("utf8 version");
    assert_eq!(ver, CRATE_VERSION);

    // Null destroy & free are safe no-ops.
    unsafe {
        hogman_mobile_destroy(ptr::null_mut());
        hogman_mobile_free_string(ptr::null_mut());
    }

    // Bad JSON & out-of-range worker_threads in create fail cleanly with error buffer filled.
    let mut err_buf = [0 as c_char; 256];
    let bad_json = CString::new("{not valid json").unwrap();
    let h = unsafe { hogman_mobile_create(bad_json.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
    assert!(h.is_null());
    assert!(read_err_buf(&err_buf).contains("invalid config JSON"));

    let bad_threads = CString::new(r#"{"worker_threads": 99}"#).unwrap();
    let h = unsafe {
        hogman_mobile_create(bad_threads.as_ptr(), err_buf.as_mut_ptr(), err_buf.len())
    };
    assert!(h.is_null());
    assert!(read_err_buf(&err_buf).contains("worker_threads"));

    // Tiny error buffer (len == 1) must still null-terminate safely.
    let mut tiny_buf = [b'X' as c_char; 1];
    let h = unsafe { hogman_mobile_create(bad_json.as_ptr(), tiny_buf.as_mut_ptr(), 1) };
    assert!(h.is_null());
    assert_eq!(tiny_buf[0], 0);

    // Invalid UTF-8 C string must fail cleanly with HOGMAN_ERR_INVALID_UTF8.
    let invalid_utf8: [u8; 3] = [0xff, 0xfe, 0x00];
    let h = unsafe {
        hogman_mobile_create(
            invalid_utf8.as_ptr().cast::<c_char>(),
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    assert!(h.is_null());

    // Null handle rejected by every API without panicking.
    let scope_c = CString::new("alpha").unwrap();
    let mut port: u16 = 0;
    let mut flags: u32 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_start_scope(
                ptr::null_mut(),
                bad_json.as_ptr(),
                &mut port,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(
            hogman_mobile_stop_scope(ptr::null_mut(), scope_c.as_ptr()),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(hogman_mobile_on_background(ptr::null_mut()), HOGMAN_ERR_INVALID_ARG);
        assert_eq!(
            hogman_mobile_on_foreground(ptr::null_mut(), &mut flags),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(
            hogman_mobile_quarantine_scope(ptr::null_mut(), scope_c.as_ptr()),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(
            hogman_mobile_register_event_cb(ptr::null_mut(), None, ptr::null_mut()),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(
            hogman_mobile_get_scope_port(ptr::null_mut(), scope_c.as_ptr(), &mut port),
            HOGMAN_ERR_INVALID_ARG
        );
        assert!(hogman_mobile_snapshot_json(ptr::null_mut()).is_null());
        assert_eq!(
            hogman_mobile_delete_pen_identity(ptr::null_mut(), scope_c.as_ptr()),
            HOGMAN_ERR_INVALID_ARG
        );
    }

    // Valid handle with invalid arguments / bad JSON / invalid UTF-8 / missing scope.
    let handle = unsafe { hogman_mobile_create(ptr::null(), ptr::null_mut(), 0) };
    assert!(!handle.is_null());
    unsafe {
        assert_eq!(
            hogman_mobile_start_scope(handle, ptr::null(), &mut port, err_buf.as_mut_ptr(), err_buf.len()),
            HOGMAN_ERR_INVALID_ARG
        );
        assert_eq!(
            hogman_mobile_start_scope(
                handle,
                bad_json.as_ptr(),
                &mut port,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_ERR_INVALID_JSON
        );
        assert_eq!(
            hogman_mobile_start_scope(
                handle,
                invalid_utf8.as_ptr().cast::<c_char>(),
                &mut port,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_ERR_INVALID_UTF8
        );
        assert_eq!(
            hogman_mobile_stop_scope(handle, scope_c.as_ptr()),
            HOGMAN_ERR_NOT_FOUND
        );
        assert_eq!(
            hogman_mobile_quarantine_scope(handle, scope_c.as_ptr()),
            HOGMAN_ERR_NOT_FOUND
        );
        assert_eq!(
            hogman_mobile_get_scope_port(handle, scope_c.as_ptr(), &mut port),
            HOGMAN_ERR_NOT_FOUND
        );
        hogman_mobile_destroy(handle);
    }
}

#[test]
fn ffi_full_lifecycle_foreground_rebind_switch_and_quarantine_callback() {
    let cfg_json = CString::new(r#"{"worker_threads": 2}"#).unwrap();
    let mut err_buf = [0 as c_char; 512];
    let handle =
        unsafe { hogman_mobile_create(cfg_json.as_ptr(), err_buf.as_mut_ptr(), err_buf.len()) };
    assert!(!handle.is_null(), "create failed: {}", read_err_buf(&err_buf));

    let collector = Box::new(EventCollector {
        events: Mutex::new(Vec::new()),
    });
    let collector_ptr = (&*collector as *const EventCollector).cast_mut().cast::<c_void>();
    unsafe {
        assert_eq!(
            hogman_mobile_register_event_cb(handle, Some(test_event_cb), collector_ptr),
            HOGMAN_OK
        );
    }

    // 1. Start scope "alpha"
    let pen_a = GroupId::generate().expect("pen a");
    let pen_a_hex = CString::new(pen_a.to_hex()).unwrap();
    let scope_a = CString::new("alpha").unwrap();
    let scope_a_json = build_scope_json(pen_a, "alpha", Some("alpha"));
    let mut port_a: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_start_scope(
                handle,
                scope_a_json.as_ptr(),
                &mut port_a,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_OK,
            "start_scope failed: {}",
            read_err_buf(&err_buf)
        );
    }
    assert_ne!(port_a, 0);
    assert!(TcpStream::connect(("127.0.0.1", port_a)).is_ok());

    // Duplicate scope fails cleanly.
    let mut dup_port: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_start_scope(
                handle,
                scope_a_json.as_ptr(),
                &mut dup_port,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_ERR_ALREADY_EXISTS
        );
    }

    // Query port matches.
    let mut queried_port: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_get_scope_port(handle, scope_a.as_ptr(), &mut queried_port),
            HOGMAN_OK
        );
    }
    assert_eq!(queried_port, port_a);

    // 2. Foreground resume re-binds exact same port (`HOGMAN_FOREGROUND_ALL_SAME_PORT`).
    let mut fg_flags: u32 = 0;
    unsafe {
        assert_eq!(hogman_mobile_on_foreground(handle, &mut fg_flags), HOGMAN_OK);
    }
    assert_eq!(fg_flags, HOGMAN_FOREGROUND_ALL_SAME_PORT);
    assert!(TcpStream::connect(("127.0.0.1", port_a)).is_ok());

    // 3. Background + port claimed by rival -> foreground allocates new port & signals recreate.
    unsafe {
        assert_eq!(hogman_mobile_on_background(handle), HOGMAN_OK);
    }
    let rival = TcpListener::bind(("127.0.0.1", port_a)).expect("rival holds old port");
    let mut fg_flags_2: u32 = 0;
    unsafe {
        assert_eq!(hogman_mobile_on_foreground(handle, &mut fg_flags_2), HOGMAN_OK);
    }
    assert_eq!(fg_flags_2 & HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED, HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED);
    let mut new_port_a: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_get_scope_port(handle, scope_a.as_ptr(), &mut new_port_a),
            HOGMAN_OK
        );
    }
    assert_ne!(new_port_a, port_a);
    assert!(TcpStream::connect(("127.0.0.1", new_port_a)).is_ok());
    drop(rival);

    // 4. Serialized Android pen switch: alpha -> beta.
    let pen_b = GroupId::generate().expect("pen b");
    let pen_b_hex = CString::new(pen_b.to_hex()).unwrap();
    let scope_b = CString::new("beta").unwrap();
    let scope_b_json = build_scope_json(pen_b, "beta", Some("beta"));
    let mut port_b: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_switch_active_pen(
                handle,
                scope_a.as_ptr(),
                scope_b_json.as_ptr(),
                &mut port_b,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_OK,
            "switch failed: {}",
            read_err_buf(&err_buf)
        );
    }
    assert_ne!(port_b, 0);
    assert!(TcpStream::connect(("127.0.0.1", new_port_a)).is_err());
    assert!(TcpStream::connect(("127.0.0.1", port_b)).is_ok());

    // 5. Quarantine beta -> closes port_b, zeroes GMK, fires HOGMAN_EVENT_SCOPE_QUARANTINED, preserves identity!
    unsafe {
        assert_eq!(hogman_mobile_quarantine_scope(handle, scope_b.as_ptr()), HOGMAN_OK);
    }
    assert!(TcpStream::connect(("127.0.0.1", port_b)).is_err());

    // Snapshot JSON shows beta quarantined, GMK zeroized, identity + pk_recovery preserved!
    let snap_ptr = unsafe { hogman_mobile_snapshot_json(handle) };
    assert!(!snap_ptr.is_null());
    let snap_str = unsafe { CStr::from_ptr(snap_ptr) }.to_str().expect("utf8").to_owned();
    unsafe { hogman_mobile_free_string(snap_ptr) };

    let snap: RuntimeSnapshot = serde_json::from_str(&snap_str).expect("parse snapshot json");
    let beta_scope = snap.scopes.iter().find(|s| s.scope_id == "beta").expect("beta scope");
    assert!(beta_scope.quarantined);
    assert!(!beta_scope.listener_running);
    assert!(!beta_scope.has_gmk_in_memory);
    let beta_id = snap
        .pen_identities
        .iter()
        .find(|p| p.pen_id == pen_b)
        .expect("beta identity preserved");
    assert!(beta_id.pen_quarantined);
    assert!(!beta_id.has_gmk_in_memory);
    assert!(!beta_id.endpoint_active);

    // Restarting quarantined beta fails closed with HOGMAN_ERR_QUARANTINED.
    let mut dummy_port: u16 = 0;
    unsafe {
        assert_eq!(
            hogman_mobile_start_scope(
                handle,
                scope_b_json.as_ptr(),
                &mut dummy_port,
                err_buf.as_mut_ptr(),
                err_buf.len()
            ),
            HOGMAN_ERR_QUARANTINED
        );
    }

    // Explicit user deletion removes preserved identity keypair & pk_recovery pin.
    unsafe {
        assert_eq!(hogman_mobile_delete_pen_identity(handle, pen_b_hex.as_ptr()), HOGMAN_OK);
        assert_eq!(hogman_mobile_delete_pen_identity(handle, pen_b_hex.as_ptr()), HOGMAN_ERR_NOT_FOUND);
        assert_eq!(hogman_mobile_delete_pen_identity(handle, pen_a_hex.as_ptr()), HOGMAN_OK);
    }

    // Verify all expected event callback kinds fired cleanly.
    let captured = collector.events.lock().expect("lock");
    assert!(captured.iter().any(|e| e.kind == HOGMAN_EVENT_SCOPE_STARTED && e.scope_id == "alpha"));
    assert!(captured.iter().any(|e| e.kind == HOGMAN_EVENT_FOREGROUND_RESUMED));
    assert!(captured.iter().any(|e| e.kind == HOGMAN_EVENT_SCOPE_PORT_CHANGED && e.scope_id == "alpha"));
    assert!(captured.iter().any(|e| e.kind == HOGMAN_EVENT_SCOPE_STOPPED && e.scope_id == "alpha"));
    assert!(captured.iter().any(|e| e.kind == HOGMAN_EVENT_PEN_SWITCHED && e.scope_id == "beta"));
    let kick_ev = captured
        .iter()
        .find(|e| e.kind == HOGMAN_EVENT_SCOPE_QUARANTINED && e.scope_id == "beta")
        .expect("quarantine event callback must fire");
    assert!(kick_ev.payload_json.contains(r#""purge_webview_data":true"#));
    assert!(kick_ev.payload_json.contains(r#""identity_preserved":true"#));
    drop(captured);

    // Unregister callback before dropping collector & handle.
    unsafe {
        assert_eq!(
            hogman_mobile_register_event_cb(handle, None, ptr::null_mut()),
            HOGMAN_OK
        );
        hogman_mobile_destroy(handle);
    }
}
