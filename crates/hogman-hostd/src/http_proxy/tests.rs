use http::header::{self, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};

use super::headers::strip_hop_by_hop_headers;
use super::websocket::{
    compute_websocket_accept, is_valid_websocket_key, is_websocket_upgrade_request,
    validate_websocket_upgrade_response,
};
use super::*;
use crate::config::SetCookieGuardMode;

#[test]
fn triple_lock_enforces_exact_4_way_equality_and_header_rules() {
    let fqdn = "app--mypen.pens.example";

    // 1. Happy path HTTP/1.1
    let req_ok = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, fqdn)
        .body(())
        .unwrap();
    assert_eq!(verify_triple_lock(&req_ok, fqdn, fqdn), Ok(fqdn.to_owned()));

    // 2. HTTP/1.1 with explicit :443 port allowed
    let req_443 = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, "APP--MYPEN.PENS.EXAMPLE:443")
        .body(())
        .unwrap();
    assert_eq!(verify_triple_lock(&req_443, fqdn, fqdn), Ok(fqdn.to_owned()));

    // 3. SNI != Host -> 421 Misdirected Request
    let req_bad_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, "other--mypen.pens.example")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_bad_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 4. stream_target != SNI -> 421 Misdirected Request
    assert_eq!(
        verify_triple_lock(&req_ok, "other--mypen.pens.example", fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 5. HTTP/2 :authority != Host -> 421 Misdirected Request
    let req_h2_mismatch = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://app--mypen.pens.example/hello")
        .header(header::HOST, "other--mypen.pens.example")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_h2_mismatch, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 6. HTTP/2 happy path (with matching Host and without Host)
    let req_h2_ok = Request::builder()
        .version(Version::HTTP_2)
        .uri("https://app--mypen.pens.example/hello")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_h2_ok, fqdn, fqdn),
        Ok(fqdn.to_owned())
    );

    // 7. Duplicate Host header -> 400 Bad Request
    let req_dup_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .header(header::HOST, fqdn)
        .header(header::HOST, fqdn)
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_dup_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );

    // 8. Missing Host header in HTTP/1.1 -> 400 Bad Request
    let req_no_host = Request::builder()
        .version(Version::HTTP_11)
        .uri("/hello")
        .body(())
        .unwrap();
    assert_eq!(
        verify_triple_lock(&req_no_host, fqdn, fqdn)
            .unwrap_err()
            .status_code(),
        StatusCode::BAD_REQUEST
    );
}

#[test]
fn set_cookie_guard_blocks_wider_domains_and_preserves_exact_and_host_only() {
    let fqdn = "app--mypen.pens.example";
    let mut headers = http::HeaderMap::new();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("sid=abc; HttpOnly; Secure; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("exact=1; Domain=app--mypen.pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_dot=bad; Domain=.pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_apex=bad; Domain=pens.example; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("toss_sibling=bad; Domain=other--mypen.pens.example"),
    );
    headers.append(
        HeaderName::from_static("set-cookie2"),
        HeaderValue::from_static("legacy=1"),
    );

    let stripped =
        enforce_set_cookie_guard(&mut headers, fqdn, SetCookieGuardMode::Strip).unwrap();
    assert_eq!(stripped, 3);
    assert!(headers.get("set-cookie2").is_none());

    let remaining: Vec<&str> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .collect();
    assert_eq!(remaining.len(), 2);
    assert!(remaining[0].starts_with("sid=abc"));
    assert!(remaining[1].starts_with("exact=1"));
}

#[test]
fn response_hardening_sets_oac_and_strips_hsts_subdomains_and_preload() {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains; preload"),
    );
    harden_response_headers(&mut headers);

    assert_eq!(headers.get("origin-agent-cluster").unwrap(), "?1");
    let hsts = headers
        .get(header::STRICT_TRANSPORT_SECURITY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(hsts, "max-age=31536000");
    assert!(!hsts.to_ascii_lowercase().contains("includesubdomains"));
    assert!(!hsts.to_ascii_lowercase().contains("preload"));
}

#[test]
fn websocket_upgrade_validation_rejects_h2c_smuggling_and_verifies_rfc6455_accept() {
    // RFC 6455 Section 1.3 canonical test vector.
    let rfc_key = "dGhlIHNhbXBsZSBub25jZQ==";
    assert!(is_valid_websocket_key(rfc_key));
    assert_eq!(
        compute_websocket_accept(rfc_key),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    // Reject malformed keys (wrong length, non-base64, non-zero pad bits, missing padding).
    assert!(!is_valid_websocket_key(""));
    assert!(!is_valid_websocket_key("short=="));
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ="));
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZR==")); // 'R' has non-zero low nibble
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25j*Q=="));

    // Valid RFC 6455 WebSocket upgrade request passes.
    let valid_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(is_websocket_upgrade_request(&valid_req));

    // Smuggling attempt: Upgrade: websocket + Upgrade: h2c + HTTP2-Settings MUST be rejected!
    let dual_upgrade_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade, HTTP2-Settings")
        .header(header::UPGRADE, "websocket")
        .header(header::UPGRADE, "h2c")
        .header("http2-settings", "AAMAAABkAARAAAAAAAIAAAAA")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&dual_upgrade_req));

    // Comma-list Upgrade: websocket, h2c MUST be rejected!
    let comma_upgrade_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket, h2c")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&comma_upgrade_req));

    // Missing or wrong Sec-WebSocket-Version MUST be rejected!
    let bad_ver_req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri("/ws")
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_KEY, rfc_key)
        .header(header::SEC_WEBSOCKET_VERSION, "8")
        .body(())
        .unwrap();
    assert!(!is_websocket_upgrade_request(&bad_ver_req));

    // strip_hop_by_hop_headers unconditionally strips Connection/Upgrade/HTTP2-Settings and
    // dynamic Connection tokens; when preserve_upgrade=true it inserts ONLY canonical headers.
    let mut hdrs = http::HeaderMap::new();
    hdrs.insert(header::CONNECTION, HeaderValue::from_static("Upgrade, X-Hogman-Peer-Id"));
    hdrs.append(header::UPGRADE, HeaderValue::from_static("websocket"));
    hdrs.append(header::UPGRADE, HeaderValue::from_static("h2c"));
    hdrs.insert(
        HeaderName::from_static("http2-settings"),
        HeaderValue::from_static("AAMAAABkAARAAAAAAAIAAAAA"),
    );
    hdrs.insert(
        HeaderName::from_static("x-hogman-peer-id"),
        HeaderValue::from_static("spoofed"),
    );

    let mut stripped_plain = hdrs.clone();
    strip_hop_by_hop_headers(&mut stripped_plain, false);
    assert!(stripped_plain.get(header::CONNECTION).is_none());
    assert!(stripped_plain.get(header::UPGRADE).is_none());
    assert!(stripped_plain.get("http2-settings").is_none());
    assert!(stripped_plain.get("x-hogman-peer-id").is_none());

    let mut stripped_ws = hdrs;
    strip_hop_by_hop_headers(&mut stripped_ws, true);
    assert_eq!(
        stripped_ws.get_all(header::CONNECTION).iter().count(),
        1
    );
    assert_eq!(stripped_ws.get(header::CONNECTION).unwrap(), "Upgrade");
    assert_eq!(stripped_ws.get_all(header::UPGRADE).iter().count(), 1);
    assert_eq!(stripped_ws.get(header::UPGRADE).unwrap(), "websocket");
    assert!(stripped_ws.get("http2-settings").is_none());
    assert!(stripped_ws.get("x-hogman-peer-id").is_none());

    // Validate 101 Switching Protocols response checks.
    let expected_accept = compute_websocket_accept(rfc_key);
    let good_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
        .body(())
        .unwrap();
    assert!(validate_websocket_upgrade_response(
        &good_101,
        &expected_accept
    ));

    let h2c_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "h2c")
        .header(header::SEC_WEBSOCKET_ACCEPT, &expected_accept)
        .body(())
        .unwrap();
    assert!(!validate_websocket_upgrade_response(
        &h2c_101,
        &expected_accept
    ));

    let wrong_accept_101 = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .body(())
        .unwrap();
    assert!(!validate_websocket_upgrade_response(
        &wrong_accept_101,
        &expected_accept
    ));
}
