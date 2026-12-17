use aws_lc_rs::digest;
use http::header;
use http::{Method, Request, Response, StatusCode, Version};

/// RFC 6455 Section 1.3 WebSocket accept GUID.
const WEBSOCKET_ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn decode_base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates that `raw` is a canonical 24-character RFC 4648 base64 encoding of a
/// 16-byte WebSocket nonce (RFC 6455 Section 4.1).
pub(super) fn is_valid_websocket_key(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    for &b in &bytes[..22] {
        if decode_base64_sextet(b).is_none() {
            return false;
        }
    }
    // 16 bytes = 128 bits = 21*6 + 2 bits -> the 4 trailing padding bits of char 21 must be zero.
    matches!(decode_base64_sextet(bytes[21]), Some(v) if (v & 0x0f) == 0)
}

fn base64_encode_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(TABLE[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Computes the exact RFC 6455 `Sec-WebSocket-Accept` digest:
/// `base64(SHA-1(client_sec_ws_key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))`.
pub(super) fn compute_websocket_accept(client_key: &str) -> String {
    let mut combined = String::with_capacity(client_key.len() + WEBSOCKET_ACCEPT_GUID.len());
    combined.push_str(client_key);
    combined.push_str(WEBSOCKET_ACCEPT_GUID);
    let hash = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, combined.as_bytes());
    base64_encode_standard(hash.as_ref())
}

/// Validates an inbound RFC 6455 HTTP/1.1 WebSocket upgrade request and returns its
/// validated 24-char `Sec-WebSocket-Key` on success.
///
/// Strictly requires:
/// - `GET` + `HTTP/1.1`
/// - Exactly one `Upgrade` header whose trimmed ASCII value equals `"websocket"`
///   (case-insensitive; rejects extra `Upgrade: h2c` or comma-separated lists)
/// - `Connection` header containing the token `upgrade`
/// - Exactly one valid 16-byte base64 (24-char) `Sec-WebSocket-Key` header
/// - Exactly one `Sec-WebSocket-Version: 13` header
pub(super) fn extract_validated_websocket_key<B>(req: &Request<B>) -> Option<String> {
    if *req.method() != Method::GET || req.version() != Version::HTTP_11 {
        return None;
    }

    let mut upg_iter = req.headers().get_all(header::UPGRADE).iter();
    let upg_val = upg_iter.next()?.to_str().ok()?.trim();
    if upg_iter.next().is_some() || !upg_val.eq_ignore_ascii_case("websocket") {
        return None;
    }

    let has_upgrade_conn = req
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| s.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")));
    if !has_upgrade_conn {
        return None;
    }

    let mut ver_iter = req.headers().get_all(header::SEC_WEBSOCKET_VERSION).iter();
    let ver_val = ver_iter.next()?.to_str().ok()?.trim();
    if ver_iter.next().is_some() || ver_val != "13" {
        return None;
    }

    let mut key_iter = req.headers().get_all(header::SEC_WEBSOCKET_KEY).iter();
    let key_val = key_iter.next()?.to_str().ok()?.trim();
    if key_iter.next().is_some() || !is_valid_websocket_key(key_val) {
        return None;
    }

    Some(key_val.to_owned())
}

#[cfg(test)]
pub(super) fn is_websocket_upgrade_request<B>(req: &Request<B>) -> bool {
    extract_validated_websocket_key(req).is_some()
}

/// Strictly validates an upstream `101 Switching Protocols` response against RFC 6455:
/// - Exactly one `Upgrade` header equal to `"websocket"` (case-insensitive, single token)
/// - `Connection` header containing token `"upgrade"` (case-insensitive)
/// - Exactly one `Sec-WebSocket-Accept` header matching `expected_accept`
pub(super) fn validate_websocket_upgrade_response<B>(
    resp: &Response<B>,
    expected_accept: &str,
) -> bool {
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        return false;
    }

    let mut upg_iter = resp.headers().get_all(header::UPGRADE).iter();
    let Some(upg_val) = upg_iter.next().and_then(|v| v.to_str().ok()).map(str::trim) else {
        return false;
    };
    if upg_iter.next().is_some() || !upg_val.eq_ignore_ascii_case("websocket") {
        return false;
    }

    let mut has_upgrade_conn = false;
    for val in resp.headers().get_all(header::CONNECTION) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        if s.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")) {
            has_upgrade_conn = true;
        }
    }
    if !has_upgrade_conn {
        return false;
    }

    let mut accept_iter = resp.headers().get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
    let Some(accept_val) = accept_iter
        .next()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    else {
        return false;
    };
    if accept_iter.next().is_some() || accept_val != expected_accept {
        return false;
    }

    true
}
