//! Pre-`hyper` streaming `AsyncRead` `Cookie:` discard filter for the local Admin UI.
//!
//! Browsers share the `127.0.0.1` cookie jar across all localhost ports, so unrelated
//! local dev apps can cause browsers to send 700–800 KiB `Cookie:` headers to
//! `http://127.0.0.1:<ephemeral>/`. `hyper 1.13.1` caps HTTP/1.1 header buffers at
//! ~408 KiB and rejects those requests with `431 Request Header Fields Too Large`.
//!
//! [`CookieDiscardStream`] wraps the accepted `TcpStream` *before* `hyper`, parses the
//! HTTP/1.1 request head line-by-line in O(1) memory, discards any `Cookie:` header
//! lines (including folded continuations and repeated `Cookie:` headers) up to a hard
//! `2 MiB` cap, and caps all remaining non-Cookie headers to `16 KiB`.

use std::fmt;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Hard cap on total discarded `Cookie:` header bytes per HTTP request (2 MiB).
pub const MAX_COOKIE_DISCARD_BYTES: usize = 2 * 1024 * 1024;

/// Hard cap on all non-Cookie HTTP request-line + header bytes per request (16 KiB).
pub const MAX_NON_COOKIE_HEADER_BYTES: usize = 16 * 1024;

/// Fixed internal scratch buffer size for O(1) streaming reads (4 KiB).
const STREAM_SCRATCH_BYTES: usize = 4096;

/// Lowercase prefix identifying a `Cookie:` header line.
const COOKIE_PREFIX: &[u8; 7] = b"cookie:";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterState {
    RequestLine,
    HeaderLineStart { last_was_cookie: bool },
    EndHeadersCr,
    DiscardCookieLine,
    ForwardHeaderLine,
    Body { remaining: u64 },
    Passthrough,
}

/// Streaming `AsyncRead` + `AsyncWrite` wrapper that strips `Cookie:` request headers
/// in O(1) RAM before `hyper` parses the HTTP/1.1 request head.
pub struct CookieDiscardStream<S> {
    inner: S,
    max_cookie_discard: usize,
    max_non_cookie_headers: usize,
    state: FilterState,
    raw_buf: [u8; STREAM_SCRATCH_BYTES],
    raw_pos: usize,
    raw_len: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    prefix: [u8; 7],
    prefix_len: usize,
    request_line: Vec<u8>,
    is_ws_upgrade_request_line: bool,
    current_header: Vec<u8>,
    non_cookie_bytes: usize,
    discarded_cookie_bytes: usize,
    total_discarded_cookie_bytes: u64,
    content_length: Option<u64>,
    upgrade_is_websocket: Option<bool>,
    saw_connection_upgrade: bool,
}

impl<S> fmt::Debug for CookieDiscardStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieDiscardStream")
            .field("state", &self.state)
            .field("non_cookie_bytes", &self.non_cookie_bytes)
            .field("discarded_cookie_bytes", &self.discarded_cookie_bytes)
            .field("total_discarded_cookie_bytes", &self.total_discarded_cookie_bytes)
            .finish_non_exhaustive()
    }
}

impl<S> CookieDiscardStream<S> {
    /// Wraps `inner` with the default V2 limits (`2 MiB` Cookie discard, `16 KiB` non-Cookie).
    pub fn new(inner: S) -> Self {
        Self::with_limits(inner, MAX_COOKIE_DISCARD_BYTES, MAX_NON_COOKIE_HEADER_BYTES)
    }

    /// Wraps `inner` with custom per-request limits (useful for deterministic unit tests).
    pub fn with_limits(
        inner: S,
        max_cookie_discard: usize,
        max_non_cookie_headers: usize,
    ) -> Self {
        Self {
            inner,
            max_cookie_discard,
            max_non_cookie_headers,
            state: FilterState::RequestLine,
            raw_buf: [0u8; STREAM_SCRATCH_BYTES],
            raw_pos: 0,
            raw_len: 0,
            out_buf: Vec::with_capacity(1024),
            out_pos: 0,
            prefix: [0u8; 7],
            prefix_len: 0,
            request_line: Vec::with_capacity(64),
            is_ws_upgrade_request_line: false,
            current_header: Vec::with_capacity(256),
            non_cookie_bytes: 0,
            discarded_cookie_bytes: 0,
            total_discarded_cookie_bytes: 0,
            content_length: None,
            upgrade_is_websocket: None,
            saw_connection_upgrade: false,
        }
    }

    /// Total number of `Cookie:` bytes discarded across the lifetime of this stream.
    pub fn total_discarded_cookie_bytes(&self) -> u64 {
        self.total_discarded_cookie_bytes
    }

    fn charge_non_cookie(&mut self, n: usize) -> io::Result<()> {
        self.non_cookie_bytes = self.non_cookie_bytes.saturating_add(n);
        if self.non_cookie_bytes > self.max_non_cookie_headers {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "non-Cookie HTTP headers exceed {} byte limit",
                    self.max_non_cookie_headers
                ),
            ));
        }
        Ok(())
    }

    fn charge_cookie_discard(&mut self, n: usize) -> io::Result<()> {
        self.discarded_cookie_bytes = self.discarded_cookie_bytes.saturating_add(n);
        self.total_discarded_cookie_bytes = self.total_discarded_cookie_bytes.saturating_add(n as u64);
        if self.discarded_cookie_bytes > self.max_cookie_discard {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "discarded Cookie headers exceed {} byte cap",
                    self.max_cookie_discard
                ),
            ));
        }
        Ok(())
    }

    fn finish_headers(&mut self) {
        let valid_ws_upgrade = self.is_ws_upgrade_request_line
            && self.upgrade_is_websocket == Some(true)
            && self.saw_connection_upgrade
            && self.content_length.is_none_or(|n| n == 0);
        if valid_ws_upgrade {
            self.state = FilterState::Passthrough;
        } else if let Some(len) = self.content_length.filter(|&n| n > 0) {
            self.state = FilterState::Body { remaining: len };
        } else {
            self.reset_for_next_request();
        }
    }

    fn reset_for_next_request(&mut self) {
        self.state = FilterState::RequestLine;
        self.prefix_len = 0;
        self.request_line.clear();
        self.is_ws_upgrade_request_line = false;
        self.current_header.clear();
        self.non_cookie_bytes = 0;
        self.discarded_cookie_bytes = 0;
        self.content_length = None;
        self.upgrade_is_websocket = None;
        self.saw_connection_upgrade = false;
    }

    fn inspect_completed_header(&mut self) -> io::Result<()> {
        let line = trim_line_ending(&self.current_header);
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let trimmed_name = trim_ascii_ows(raw_name);
            let val_bytes = trim_ascii_ows(&line[colon + 1..]);
            if trimmed_name.eq_ignore_ascii_case(b"transfer-encoding") {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "Transfer-Encoding header is not permitted on local Admin UI requests",
                ));
            } else if raw_name.eq_ignore_ascii_case(b"upgrade") {
                if val_bytes.eq_ignore_ascii_case(b"websocket") {
                    if self.upgrade_is_websocket.is_none() {
                        self.upgrade_is_websocket = Some(true);
                    }
                } else {
                    self.upgrade_is_websocket = Some(false);
                }
            } else if raw_name.eq_ignore_ascii_case(b"connection") {
                if val_bytes
                    .split(|&b| b == b',')
                    .any(|tok| trim_ascii_ows(tok).eq_ignore_ascii_case(b"upgrade"))
                {
                    self.saw_connection_upgrade = true;
                }
            } else if trimmed_name.eq_ignore_ascii_case(b"content-length") {
                let val_str = std::str::from_utf8(val_bytes).map_err(|_| {
                    io::Error::new(ErrorKind::InvalidData, "invalid Content-Length header")
                })?;
                let parsed = val_str.parse::<u64>().map_err(|_| {
                    io::Error::new(ErrorKind::InvalidData, "non-numeric Content-Length header")
                })?;
                if let Some(prev) = self.content_length
                    && prev != parsed
                {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "conflicting duplicate Content-Length headers",
                    ));
                }
                self.content_length = Some(parsed);
            }
        }
        self.current_header.clear();
        Ok(())
    }

    fn process_raw_bytes(&mut self) -> io::Result<()> {
        while self.raw_pos < self.raw_len {
            let start = self.raw_pos;
            let end = self.raw_len;
            match self.state {
                FilterState::RequestLine => {
                    if let Some(nl) = self.raw_buf[start..end].iter().position(|&b| b == b'\n') {
                        let copy_end = start + nl + 1;
                        self.charge_non_cookie(copy_end - start)?;
                        self.out_buf
                            .extend_from_slice(&self.raw_buf[start..copy_end]);
                        self.request_line
                            .extend_from_slice(&self.raw_buf[start..copy_end]);
                        self.is_ws_upgrade_request_line =
                            is_exact_ws_upgrade_request_line(&self.request_line);
                        self.request_line.clear();
                        self.raw_pos = copy_end;
                        self.state = FilterState::HeaderLineStart {
                            last_was_cookie: false,
                        };
                    } else {
                        self.charge_non_cookie(end - start)?;
                        self.out_buf.extend_from_slice(&self.raw_buf[start..end]);
                        self.request_line.extend_from_slice(&self.raw_buf[start..end]);
                        self.raw_pos = end;
                    }
                }
                FilterState::HeaderLineStart { last_was_cookie } => {
                    let b = self.raw_buf[start];
                    self.raw_pos += 1;
                    if self.prefix_len == 0 {
                        if b == b'\r' {
                            self.state = FilterState::EndHeadersCr;
                            continue;
                        }
                        if b == b'\n' {
                            self.charge_non_cookie(1)?;
                            self.out_buf.push(b'\n');
                            self.finish_headers();
                            continue;
                        }
                        if last_was_cookie && (b == b' ' || b == b'\t') {
                            self.charge_cookie_discard(1)?;
                            self.state = FilterState::DiscardCookieLine;
                            continue;
                        }
                    }

                    let idx = self.prefix_len;
                    self.prefix[idx] = b;
                    self.prefix_len += 1;

                    if b.to_ascii_lowercase() == COOKIE_PREFIX[idx] {
                        if self.prefix_len == COOKIE_PREFIX.len() {
                            self.prefix_len = 0;
                            self.charge_cookie_discard(COOKIE_PREFIX.len())?;
                            self.state = FilterState::DiscardCookieLine;
                        }
                    } else {
                        let len = self.prefix_len;
                        let mut flushed = [0u8; 7];
                        flushed[..len].copy_from_slice(&self.prefix[..len]);
                        self.prefix_len = 0;
                        self.charge_non_cookie(len)?;
                        self.out_buf.extend_from_slice(&flushed[..len]);
                        self.current_header.extend_from_slice(&flushed[..len]);
                        if b == b'\n' {
                            self.inspect_completed_header()?;
                            self.state = FilterState::HeaderLineStart {
                                last_was_cookie: false,
                            };
                        } else {
                            self.state = FilterState::ForwardHeaderLine;
                        }
                    }
                }
                FilterState::EndHeadersCr => {
                    let b = self.raw_buf[start];
                    self.raw_pos += 1;
                    if b == b'\n' {
                        self.charge_non_cookie(2)?;
                        self.out_buf.extend_from_slice(b"\r\n");
                        self.finish_headers();
                    } else {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "malformed CR without LF terminating HTTP headers",
                        ));
                    }
                }
                FilterState::DiscardCookieLine => {
                    if let Some(nl) = self.raw_buf[start..end].iter().position(|&b| b == b'\n') {
                        self.charge_cookie_discard(nl + 1)?;
                        self.raw_pos = start + nl + 1;
                        self.state = FilterState::HeaderLineStart {
                            last_was_cookie: true,
                        };
                    } else {
                        self.charge_cookie_discard(end - start)?;
                        self.raw_pos = end;
                    }
                }
                FilterState::ForwardHeaderLine => {
                    if let Some(nl) = self.raw_buf[start..end].iter().position(|&b| b == b'\n') {
                        let copy_end = start + nl + 1;
                        self.charge_non_cookie(copy_end - start)?;
                        self.out_buf
                            .extend_from_slice(&self.raw_buf[start..copy_end]);
                        self.current_header
                            .extend_from_slice(&self.raw_buf[start..copy_end]);
                        self.raw_pos = copy_end;
                        self.inspect_completed_header()?;
                        self.state = FilterState::HeaderLineStart {
                            last_was_cookie: false,
                        };
                    } else {
                        self.charge_non_cookie(end - start)?;
                        self.out_buf.extend_from_slice(&self.raw_buf[start..end]);
                        self.current_header
                            .extend_from_slice(&self.raw_buf[start..end]);
                        self.raw_pos = end;
                    }
                }
                FilterState::Body { remaining } => {
                    let avail = (end - start) as u64;
                    let take = remaining.min(avail) as usize;
                    self.out_buf
                        .extend_from_slice(&self.raw_buf[start..start + take]);
                    self.raw_pos = start + take;
                    let left = remaining - take as u64;
                    if left == 0 {
                        self.reset_for_next_request();
                    } else {
                        self.state = FilterState::Body { remaining: left };
                    }
                    // Break so caller can drain body bytes immediately without extra buffering.
                    break;
                }
                FilterState::Passthrough => {
                    self.out_buf.extend_from_slice(&self.raw_buf[start..end]);
                    self.raw_pos = end;
                    break;
                }
            }

            if self.out_buf.len() >= STREAM_SCRATCH_BYTES {
                break;
            }
        }
        Ok(())
    }
}

fn is_exact_ws_upgrade_request_line(raw_line: &[u8]) -> bool {
    let line = trim_line_ending(raw_line);
    let mut parts = line.split(|&b| b == b' ');
    parts.next() == Some(b"GET")
        && parts.next() == Some(b"/api/ws")
        && parts.next() == Some(b"HTTP/1.1")
        && parts.next().is_none()
}

fn trim_line_ending(mut line: &[u8]) -> &[u8] {
    if let Some(stripped) = line.strip_suffix(b"\n") {
        line = stripped;
    }
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped;
    }
    line
}

fn trim_ascii_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b' ' || first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last == b' ' || last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

impl<S: AsyncRead + Unpin> AsyncRead for CookieDiscardStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.out_pos < this.out_buf.len() {
                let avail = &this.out_buf[this.out_pos..];
                let to_copy = avail.len().min(dst.remaining());
                dst.put_slice(&avail[..to_copy]);
                this.out_pos += to_copy;
                if this.out_pos == this.out_buf.len() {
                    this.out_buf.clear();
                    this.out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if matches!(this.state, FilterState::Passthrough) && this.raw_pos == this.raw_len {
                return Pin::new(&mut this.inner).poll_read(cx, dst);
            }

            if this.raw_pos < this.raw_len {
                if let Err(err) = this.process_raw_bytes() {
                    return Poll::Ready(Err(err));
                }
                continue;
            }

            let mut read_buf = ReadBuf::new(&mut this.raw_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        if this.prefix_len > 0 {
                            let len = this.prefix_len;
                            let mut tail = [0u8; 7];
                            tail[..len].copy_from_slice(&this.prefix[..len]);
                            this.prefix_len = 0;
                            if let Err(err) = this.charge_non_cookie(len) {
                                return Poll::Ready(Err(err));
                            }
                            this.out_buf.extend_from_slice(&tail[..len]);
                            continue;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_pos = 0;
                    this.raw_len = n;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CookieDiscardStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn discards_800_kib_cookie_bomb_and_preserves_other_headers() {
        let cookie_val = "a".repeat(800 * 1024);
        let raw = format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:44444\r\nCookie: huge={cookie_val}\r\nX-Keep: yes\r\n\r\n"
        );
        let mut filtered = CookieDiscardStream::new(raw.as_bytes());
        let mut out = String::new();
        filtered.read_to_string(&mut out).await.expect("read filtered");

        assert_eq!(
            out,
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:44444\r\nX-Keep: yes\r\n\r\n"
        );
        assert!(filtered.total_discarded_cookie_bytes() >= 800 * 1024);
    }

    #[tokio::test]
    async fn discards_folded_and_repeated_mixed_case_cookie_headers() {
        let raw = concat!(
            "POST /api/login HTTP/1.1\r\n",
            "Host: 127.0.0.1:50000\r\n",
            "cOoKiE: a=1\r\n",
            " b=2\r\n",
            "\tc=3\r\n",
            "Content-Length: 13\r\n",
            "COOKIE: d=4\r\n",
            "\r\n",
            "{\"code\":\"ok\"}"
        );
        let mut filtered = CookieDiscardStream::new(raw.as_bytes());
        let mut out = String::new();
        filtered.read_to_string(&mut out).await.expect("read filtered");

        assert_eq!(
            out,
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:50000\r\nContent-Length: 13\r\n\r\n{\"code\":\"ok\"}"
        );
    }

    #[tokio::test]
    async fn rejects_non_cookie_headers_exceeding_16_kib() {
        let big = "x".repeat(20 * 1024);
        let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nX-Big: {big}\r\n\r\n");
        let mut filtered = CookieDiscardStream::new(raw.as_bytes());
        let mut out = Vec::new();
        let err = filtered
            .read_to_end(&mut out)
            .await
            .expect_err("must reject >16 KiB non-Cookie header");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn rejects_cookie_bomb_exceeding_2_mib_cap() {
        let huge = "c".repeat(MAX_COOKIE_DISCARD_BYTES + 64);
        let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nCookie: {huge}\r\n\r\n");
        let mut filtered = CookieDiscardStream::new(raw.as_bytes());
        let mut out = Vec::new();
        let err = filtered
            .read_to_end(&mut out)
            .await
            .expect_err("must reject >2 MiB Cookie bomb");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn supports_keep_alive_second_request_with_cookies() {
        let req1 = "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nCookie: c1=1\r\nContent-Length: 2\r\n\r\n{}";
        let req2 = "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nCookie: c2=2\r\n\r\n";
        let combined = format!("{req1}{req2}");
        let mut filtered = CookieDiscardStream::new(combined.as_bytes());
        let mut out = String::new();
        filtered.read_to_string(&mut out).await.expect("keep-alive read");

        assert_eq!(
            out,
            "POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nContent-Length: 2\r\n\r\n{}GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:12345\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn transitions_to_passthrough_on_websocket_upgrade() {
        let ws_req = concat!(
            "GET /api/ws HTTP/1.1\r\n",
            "Host: 127.0.0.1:12345\r\n",
            "Cookie: stripme=1\r\n",
            "Upgrade: WebSocket\r\n",
            "Connection: keep-alive, Upgrade\r\n",
            "\r\n",
            "RAW_WS_BYTES_INCLUDING_Cookie:_SHOULD_PASS"
        );
        let mut filtered = CookieDiscardStream::new(ws_req.as_bytes());
        let mut out = String::new();
        filtered.read_to_string(&mut out).await.expect("ws passthrough");

        assert!(out.contains("RAW_WS_BYTES_INCLUDING_Cookie:_SHOULD_PASS"));
        assert!(!out.contains("stripme=1"));
    }

    #[tokio::test]
    async fn bogus_upgrade_headers_do_not_bypass_cookie_strip_or_header_cap_on_keep_alive() {
        // Request 1 carries bogus `Upgrade: dummy` (and even `Connection: Upgrade`),
        // or `Upgrade: websocket` on a non-`/api/ws` endpoint, or missing `Connection: Upgrade`,
        // or `/api/ws` with a query string. None of them may enter Passthrough!
        for req1 in [
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nUpgrade: dummy\r\nConnection: Upgrade\r\n\r\n",
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            "GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nUpgrade: websocket\r\n\r\n",
            "GET /api/ws?token=abc HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            "GET /api/ws HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nUpgrade: dummy\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        ] {
            // (a) Keep-alive request 2 MUST still have its `Cookie:` stripped.
            let req2_cookie =
                "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nCookie: leaked=secret\r\n\r\n";
            let combined = format!("{req1}{req2_cookie}");
            let mut filtered = CookieDiscardStream::new(combined.as_bytes());
            let mut out = String::new();
            filtered
                .read_to_string(&mut out)
                .await
                .expect("keep-alive must stay in HTTP framing");
            assert!(
                !out.contains("leaked=secret"),
                "Cookie was not stripped on request 2 after: {req1:?}"
            );

            // (b) Keep-alive request 2 MUST still enforce the 16 KiB non-Cookie header cap.
            let big = "x".repeat(20 * 1024);
            let req2_big =
                format!("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:12345\r\nX-Big: {big}\r\n\r\n");
            let combined_big = format!("{req1}{req2_big}");
            let mut filtered_big = CookieDiscardStream::new(combined_big.as_bytes());
            let mut buf = Vec::new();
            let err = filtered_big
                .read_to_end(&mut buf)
                .await
                .expect_err("16 KiB header cap must still apply on request 2");
            assert_eq!(err.kind(), ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn rejects_transfer_encoding_chunked_fail_closed() {
        let raw = concat!(
            "POST /api/login HTTP/1.1\r\n",
            "Host: 127.0.0.1:12345\r\n",
            "Transfer-Encoding: chunked\r\n",
            "\r\n",
            "2\r\n{}\r\n0\r\n\r\n"
        );
        let mut filtered = CookieDiscardStream::new(raw.as_bytes());
        let mut out = Vec::new();
        let err = filtered
            .read_to_end(&mut out)
            .await
            .expect_err("Transfer-Encoding must be rejected fail-closed");
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
