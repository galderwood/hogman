//! Explicit `--http` HTTP/1.1 request head validator, framing parser, and single-request
//! QUIC stream splicer for client-side `ALPN_STREAM` forwarders (`#5644`, `Sec P1-4`).

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::endpoint::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::{ResetSendOnAbort, SPLICE_BUF_BYTES, StopRecvOnAbort, is_write_stopped_io_err};

/// Maximum HTTP/1.1 request head size (including `\r\n\r\n`) accepted in `--http` mode (`16 KiB`).
pub const MAX_HTTP_MODE_HEAD_BYTES: usize = 16 * 1024;

/// Maximum time to read the complete HTTP/1.1 request head in `--http` mode (`5 s`).
pub const HTTP_MODE_HEAD_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of HTTP/1.1 request headers accepted in `--http` mode (`100`).
pub const MAX_HTTP_MODE_HEADERS: usize = 100;

/// Bounded per-read idle timeout while forwarding an HTTP/1.1 request body in `--http` mode (`30 s`).
pub const HTTP_MODE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum HTTP/1.1 chunk-size line length (including `\r\n`) accepted in `--http` mode (`4 KiB`).
pub const MAX_HTTP_CHUNK_LINE_BYTES: usize = 4 * 1024;

/// Maximum total HTTP/1.1 chunked trailer section size (including final `\r\n`) in `--http` mode (`16 KiB`).
pub const MAX_HTTP_CHUNK_TRAILER_BYTES: usize = 16 * 1024;

pub(crate) const HTTP_400_BAD_REQUEST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_403_FORBIDDEN_RESPONSE: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

pub(crate) const HTTP_503_SERVICE_UNAVAILABLE_RESPONSE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

/// Declared HTTP/1.1 request body framing parsed during `--http` head validation (`#5644`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1BodyFraming {
    /// Neither `Content-Length` nor `Transfer-Encoding` present (0-byte request body).
    Empty,
    /// Unambiguous `Content-Length: N` body length.
    ContentLength(u64),
    /// Single `Transfer-Encoding: chunked` body (no `Content-Length`).
    Chunked,
}

/// Validated HTTP/1.1 request head together with its declared body framing and any body bytes
/// already read past `\r\n\r\n` from the local TCP socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedHttp1Request {
    /// Hardened HTTP/1.1 request head ending with `Connection: close\r\n\r\n`.
    pub head: Vec<u8>,
    /// Declared body framing used to enforce unconditional single-request client→remote half-close.
    pub framing: Http1BodyFraming,
    /// Trailing bytes already read past `\r\n\r\n` belonging to this request's body (empty for
    /// [`Http1BodyFraming::Empty`] / [`Http1BodyFraming::ContentLength(0)`], and clamped to at most
    /// `N` bytes for [`Http1BodyFraming::ContentLength(N)`] so pipelined requests are discarded).
    pub buffered_body: Vec<u8>,
}

/// Rejection category returned by `--http` request head validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHeadReject {
    /// Ambiguous or malformed HTTP/1.1 request framing (`400 Bad Request`).
    BadRequest(&'static str),
    /// Security policy violation (`Host`, `Origin`, `Sec-Fetch-Site`, method, header syntax; `403 Forbidden`).
    Forbidden(&'static str),
}

/// Outcome of reading and validating an HTTP/1.1 request head in explicit `--http` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpHeadInspectOutcome {
    /// Request head passed strict `Host` / `Origin` / `Sec-Fetch-Site` and framing validation.
    Allowed(ValidatedHttp1Request),
    /// Client closed cleanly before sending any bytes.
    EmptyEof,
    /// Request failed HTTP/1.1 framing validation (`400 Bad Request`) without dialing remote.
    BadRequest(&'static str),
    /// Request failed policy validation (`403 Forbidden`) without dialing remote.
    Forbidden(&'static str),
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// `Host` header authority policy enforced in explicit `--http` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHostPolicy {
    /// Loopback TCP forwarder bound to a specific port (`127.0.0.1:<port>`, `[::1]:<port>`,
    /// `localhost:<port>`).
    LoopbackPort(u16),
    /// Local Unix socket forwarder restricting `Host` strictly to loopback/localhost authority
    /// (`localhost`, `127.0.0.1`, `[::1]`, with optional `:1..=65535`).
    UnixSocket,
}

impl HttpHostPolicy {
    /// Returns `true` iff `val` satisfies this `Host` authority policy.
    pub fn is_allowed_host(self, val: &str) -> bool {
        if !val.is_ascii() {
            return false;
        }
        let lower = val.to_ascii_lowercase();
        match self {
            Self::LoopbackPort(bound_port) => {
                let expected_v4 = format!("127.0.0.1:{bound_port}");
                let expected_v6 = format!("[::1]:{bound_port}");
                let expected_lh = format!("localhost:{bound_port}");
                lower == expected_v4 || lower == expected_v6 || lower == expected_lh
            }
            Self::UnixSocket => is_allowed_unix_socket_host_header(&lower),
        }
    }
}

fn is_valid_strict_port(raw_port: &str) -> bool {
    !raw_port.is_empty()
        && raw_port.len() <= 5
        && !raw_port.starts_with('0')
        && raw_port.bytes().all(|b| b.is_ascii_digit())
        && raw_port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn is_allowed_unix_socket_host_header(lower_ascii: &str) -> bool {
    for base in ["localhost", "127.0.0.1", "[::1]"] {
        if lower_ascii == base {
            return true;
        }
        if let Some(rest) = lower_ascii.strip_prefix(base)
            && let Some(port) = rest.strip_prefix(':')
        {
            return is_valid_strict_port(port);
        }
    }
    false
}

/// Strictly validates a raw HTTP/1.1 request head (`head_without_terminator`, without trailing
/// `\r\n\r\n`) against explicit `--http` browser CSRF, DNS-rebinding, and request-smuggling
/// rules, returning `(hardened_head, body_framing)`.
///
/// Aligned with `stream_host_http.rs`: requires origin-form `target.starts_with('/')`, strictly
/// ASCII bytes (`< 0x7F`), rejects `Upgrade` / `Connection: upgrade`, caps headers at `100`,
/// rejects ambiguous `Transfer-Encoding` + `Content-Length` dual headers, duplicate conflicting
/// `Content-Length` headers, and any `Transfer-Encoding` other than a single `chunked` coding
/// fail-closed before dialing the remote peer (`#5644`, `Sec P1-4`).
pub fn validate_http1_request_head(
    head_without_terminator: &[u8],
    host_policy: HttpHostPolicy,
) -> Result<(Vec<u8>, Http1BodyFraming), HttpHeadReject> {
    if head_without_terminator.is_empty() {
        return Err(HttpHeadReject::Forbidden("empty HTTP request head"));
    }
    if head_without_terminator.contains(&0) {
        return Err(HttpHeadReject::Forbidden("NUL byte in HTTP request head"));
    }
    if head_without_terminator.iter().any(|&b| b >= 0x7F) {
        return Err(HttpHeadReject::Forbidden(
            "non-ASCII or DEL byte in HTTP request head",
        ));
    }
    let head_str = std::str::from_utf8(head_without_terminator)
        .map_err(|_| HttpHeadReject::Forbidden("non-UTF-8 HTTP request head"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP request line"))?;
    if request_line.contains('\r') || request_line.contains('\n') {
        return Err(HttpHeadReject::Forbidden(
            "bare CR/LF in HTTP request line",
        ));
    }

    let mut req_parts = request_line.split(' ');
    let method = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP method"))?;
    let target = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP target"))?;
    let version = req_parts
        .next()
        .ok_or(HttpHeadReject::Forbidden("missing HTTP version"))?;
    if req_parts.next().is_some() {
        return Err(HttpHeadReject::Forbidden("malformed HTTP request line"));
    }
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || method == "PRI"
        || method == "CONNECT"
    {
        return Err(HttpHeadReject::Forbidden(
            "forbidden or invalid HTTP method",
        ));
    }
    // Require strict origin-form request target starting with '/' (blocks absolute-form
    // `http://...`, authority-form, and asterisk-form `*` Host bypasses).
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(HttpHeadReject::Forbidden("invalid HTTP request target"));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpHeadReject::Forbidden("unsupported HTTP version"));
    }

    let mut header_count: usize = 0;
    let mut host_count: usize = 0;
    let mut sec_fetch_site_count: usize = 0;
    let mut content_length: Option<u64> = None;
    let mut transfer_encoding_count: usize = 0;
    let mut kept_headers: Vec<&str> = Vec::new();

    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HTTP_MODE_HEADERS {
            return Err(HttpHeadReject::BadRequest("too many HTTP headers"));
        }
        if line.is_empty() {
            return Err(HttpHeadReject::Forbidden("empty line inside HTTP headers"));
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpHeadReject::Forbidden(
                "bare CR/LF in HTTP header line",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpHeadReject::Forbidden(
                "obs-fold header continuation is forbidden",
            ));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(HttpHeadReject::Forbidden("malformed HTTP header line"));
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(HttpHeadReject::Forbidden("invalid HTTP header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F) {
            return Err(HttpHeadReject::Forbidden(
                "control or non-ASCII character in HTTP header value",
            ));
        }

        if name.eq_ignore_ascii_case("host") {
            host_count = host_count.saturating_add(1);
            if host_count > 1 {
                return Err(HttpHeadReject::Forbidden("duplicate Host header"));
            }
            if !host_policy.is_allowed_host(val) {
                return Err(HttpHeadReject::Forbidden(
                    "Host header does not match allowed loopback authority",
                ));
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            return Err(HttpHeadReject::Forbidden("Upgrade header is forbidden"));
        } else if name.eq_ignore_ascii_case("origin") {
            return Err(HttpHeadReject::Forbidden("Origin header is forbidden"));
        } else if name.eq_ignore_ascii_case("sec-fetch-site") {
            sec_fetch_site_count = sec_fetch_site_count.saturating_add(1);
            if sec_fetch_site_count > 1 {
                return Err(HttpHeadReject::Forbidden(
                    "duplicate Sec-Fetch-Site header",
                ));
            }
            if !val.eq_ignore_ascii_case("none") {
                return Err(HttpHeadReject::Forbidden(
                    "Sec-Fetch-Site must be absent or none",
                ));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            for part in val.split(',') {
                let item = part.trim_matches([' ', '\t']);
                if item.is_empty() || !item.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpHeadReject::BadRequest("invalid Content-Length header"));
                }
                let parsed = item
                    .parse::<u64>()
                    .map_err(|_| HttpHeadReject::BadRequest("Content-Length overflow"))?;
                match content_length {
                    None => content_length = Some(parsed),
                    Some(prev) if prev == parsed => {}
                    Some(_) => {
                        return Err(HttpHeadReject::BadRequest(
                            "conflicting duplicate Content-Length headers",
                        ));
                    }
                }
            }
            // Re-emitted below as a single canonical `Content-Length` header.
            continue;
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if version != "HTTP/1.1" {
                return Err(HttpHeadReject::BadRequest(
                    "Transfer-Encoding is only valid in HTTP/1.1",
                ));
            }
            transfer_encoding_count = transfer_encoding_count.saturating_add(1);
            if transfer_encoding_count > 1 {
                return Err(HttpHeadReject::BadRequest(
                    "duplicate Transfer-Encoding header is forbidden",
                ));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(HttpHeadReject::BadRequest(
                    "unsupported Transfer-Encoding (only single chunked is allowed)",
                ));
            }
            // Re-emitted below as a single canonical `Transfer-Encoding: chunked` header.
            continue;
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim_matches([' ', '\t']).eq_ignore_ascii_case("upgrade"))
            {
                return Err(HttpHeadReject::Forbidden(
                    "Connection: upgrade is forbidden",
                ));
            }
            // Replaced with unconditional `Connection: close` below to reinforce single-request
            // framing alongside the unconditional client→remote QUIC FIN half-close.
            continue;
        } else if name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            // Replaced with unconditional `Connection: close` below to reinforce single-request
            // framing alongside the unconditional client→remote QUIC FIN half-close.
            continue;
        }

        kept_headers.push(line);
    }

    if host_count != 1 {
        return Err(HttpHeadReject::Forbidden("missing Host header"));
    }
    if transfer_encoding_count > 0 && content_length.is_some() {
        return Err(HttpHeadReject::BadRequest(
            "ambiguous Transfer-Encoding and Content-Length headers",
        ));
    }

    let framing = if transfer_encoding_count == 1 {
        Http1BodyFraming::Chunked
    } else if let Some(n) = content_length {
        Http1BodyFraming::ContentLength(n)
    } else {
        Http1BodyFraming::Empty
    };

    let mut out = Vec::with_capacity(head_without_terminator.len() + 64);
    out.extend_from_slice(request_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for hdr in kept_headers {
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    match framing {
        Http1BodyFraming::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        Http1BodyFraming::ContentLength(n) => {
            out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        Http1BodyFraming::Empty => {}
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok((out, framing))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Reads up to [`MAX_HTTP_MODE_HEAD_BYTES`] (`16 KiB`) within `timeout` (`5 s`) and validates
/// the HTTP/1.1 request head and declared body framing for explicit `--http` mode.
pub async fn read_and_validate_http1_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    host_policy: HttpHostPolicy,
    timeout: Duration,
) -> HttpHeadInspectOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let head_end = pos + 4;
            if head_end > MAX_HTTP_MODE_HEAD_BYTES {
                return HttpHeadInspectOutcome::Forbidden("HTTP request head exceeds 16 KiB");
            }
            let head = &buf[..pos];
            let trailing = &buf[head_end..];
            return match validate_http1_request_head(head, host_policy) {
                Ok((hardened, framing)) => {
                    let buffered_body = match framing {
                        Http1BodyFraming::Empty | Http1BodyFraming::ContentLength(0) => Vec::new(),
                        Http1BodyFraming::ContentLength(n) => {
                            let take = (trailing.len() as u64).min(n) as usize;
                            trailing[..take].to_vec()
                        }
                        Http1BodyFraming::Chunked => trailing.to_vec(),
                    };
                    HttpHeadInspectOutcome::Allowed(ValidatedHttp1Request {
                        head: hardened,
                        framing,
                        buffered_body,
                    })
                }
                Err(HttpHeadReject::BadRequest(reason)) => {
                    HttpHeadInspectOutcome::BadRequest(reason)
                }
                Err(HttpHeadReject::Forbidden(reason)) => HttpHeadInspectOutcome::Forbidden(reason),
            };
        }

        if buf.len() >= MAX_HTTP_MODE_HEAD_BYTES {
            return HttpHeadInspectOutcome::Forbidden("HTTP request head exceeds 16 KiB");
        }

        let max_read = (MAX_HTTP_MODE_HEAD_BYTES - buf.len()).min(tmp.len());
        let read_res = tokio::time::timeout_at(deadline, reader.read(&mut tmp[..max_read])).await;
        match read_res {
            Ok(Ok(0)) => {
                return if buf.is_empty() {
                    HttpHeadInspectOutcome::EmptyEof
                } else {
                    HttpHeadInspectOutcome::Forbidden("truncated HTTP request head")
                };
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return HttpHeadInspectOutcome::Forbidden("HTTP read error"),
            Err(_) => return HttpHeadInspectOutcome::Forbidden("HTTP request head read timed out"),
        }
    }
}

struct PrefixedReader<'a, R> {
    buf: Vec<u8>,
    pos: usize,
    inner: &'a mut R,
    read_timeout: Duration,
}

impl<'a, R: AsyncRead + Unpin> PrefixedReader<'a, R> {
    fn new(buffered: Vec<u8>, inner: &'a mut R, read_timeout: Duration) -> Self {
        Self {
            buf: buffered,
            pos: 0,
            inner,
            read_timeout,
        }
    }

    async fn read_inner_bounded(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        tokio::time::timeout(self.read_timeout, self.inner.read(dst))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "HTTP/1.1 request body read timed out",
                )
            })?
    }

    fn compact_if_needed(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 4096 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Reads one CRLF-terminated line (returning the bytes before `\r\n` and the total wire
    /// length including `\r\n`), rejecting lines longer than `max_wire_bytes`, premature EOF,
    /// bare LF, bare CR, or NUL bytes.
    async fn read_crlf_line(&mut self, max_wire_bytes: usize) -> io::Result<(Vec<u8>, usize)> {
        if max_wire_bytes < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 chunk framing exceeded maximum line/trailer size",
            ));
        }

        let mut tmp = [0u8; 4096];
        loop {
            let unconsumed = self.buf.len() - self.pos;
            let search_len = unconsumed.min(max_wire_bytes);
            if let Some(rel_lf) = self.buf[self.pos..self.pos + search_len]
                .iter()
                .position(|&b| b == b'\n')
            {
                if rel_lf == 0 || self.buf[self.pos + rel_lf - 1] != b'\r' {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare LF in HTTP/1.1 chunked framing",
                    ));
                }
                let line = self.buf[self.pos..self.pos + rel_lf - 1].to_vec();
                if line.contains(&b'\r') || line.contains(&0) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bare CR or NUL in HTTP/1.1 chunked framing",
                    ));
                }
                let wire_len = rel_lf + 1;
                self.pos += wire_len;
                self.compact_if_needed();
                return Ok((line, wire_len));
            }

            if unconsumed >= max_wire_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 chunk framing exceeded maximum line/trailer size",
                ));
            }

            let to_read = (max_wire_bytes - unconsumed).min(tmp.len());
            let n = self.read_inner_bounded(&mut tmp[..to_read]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF inside HTTP/1.1 chunked framing",
                ));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_exact_2(&mut self) -> io::Result<[u8; 2]> {
        let mut out = [0u8; 2];
        let mut filled = 0;
        if self.pos < self.buf.len() {
            let take = (2 - filled).min(self.buf.len() - self.pos);
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            filled += take;
            self.compact_if_needed();
        }
        while filled < 2 {
            let n = self.read_inner_bounded(&mut out[filled..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading HTTP/1.1 chunk CRLF terminator",
                ));
            }
            filled += n;
        }
        Ok(out)
    }

    async fn copy_exact<W: AsyncWrite + Unpin>(
        &mut self,
        mut remaining: u64,
        writer: &mut W,
    ) -> io::Result<()> {
        if remaining > 0 && self.pos < self.buf.len() {
            let avail = self.buf.len() - self.pos;
            let take = remaining.min(avail as u64) as usize;
            writer
                .write_all(&self.buf[self.pos..self.pos + take])
                .await?;
            self.pos += take;
            remaining -= take as u64;
            self.compact_if_needed();
        }
        if remaining > 0 {
            let mut scratch = vec![0u8; SPLICE_BUF_BYTES];
            while remaining > 0 {
                let to_read = remaining.min(scratch.len() as u64) as usize;
                let n = self.read_inner_bounded(&mut scratch[..to_read]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "unexpected EOF while reading declared HTTP/1.1 request body",
                    ));
                }
                writer.write_all(&scratch[..n]).await?;
                remaining -= n as u64;
            }
        }
        Ok(())
    }
}

fn parse_chunk_size_line(line: &[u8]) -> io::Result<u64> {
    let line_str = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk size line"))?;
    let size_part = match line_str.split_once(';') {
        Some((before_ext, ext)) => {
            if ext
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "control character in HTTP/1.1 chunk extension",
                ));
            }
            before_ext.trim_end_matches([' ', '\t'])
        }
        None => line_str,
    };
    if size_part.is_empty()
        || size_part.len() > 32
        || !size_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP/1.1 chunk size",
        ));
    }
    u64::from_str_radix(size_part, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP/1.1 chunk size overflow"))
}

fn validate_chunk_trailer_line(line: &[u8]) -> io::Result<()> {
    let line_str = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 chunk trailer line"))?;
    if line_str.starts_with(' ') || line_str.starts_with('\t') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "obs-fold continuation in HTTP/1.1 chunk trailer is forbidden",
        ));
    }
    let Some((name, raw_val)) = line_str.split_once(':') else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP/1.1 chunk trailer line",
        ));
    };
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HTTP/1.1 chunk trailer header name",
        ));
    }
    if name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("origin")
        || name.eq_ignore_ascii_case("sec-fetch-site")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "forbidden framing/security header in HTTP/1.1 chunk trailer",
        ));
    }
    let val = raw_val.trim_matches([' ', '\t']);
    if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control character in HTTP/1.1 chunk trailer value",
        ));
    }
    Ok(())
}

/// Forwards a single validated HTTP/1.1 request (head + exact declared body framing) to `writer`,
/// stopping strictly at the end of the declared body so any pipelined trailing bytes are ignored,
/// enforcing [`HTTP_MODE_BODY_READ_TIMEOUT`] per body read to prevent body slowloris (`Sec P1-4`).
pub async fn forward_http1_request<R, W>(
    writer: &mut W,
    local_read: &mut R,
    validated: ValidatedHttp1Request,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    forward_http1_request_with_timeout(writer, local_read, validated, HTTP_MODE_BODY_READ_TIMEOUT)
        .await
}

/// Like [`forward_http1_request`], with an explicit per-read body idle timeout (useful in tests).
pub async fn forward_http1_request_with_timeout<R, W>(
    writer: &mut W,
    local_read: &mut R,
    validated: ValidatedHttp1Request,
    body_read_timeout: Duration,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&validated.head).await?;

    match validated.framing {
        Http1BodyFraming::Empty | Http1BodyFraming::ContentLength(0) => Ok(()),
        Http1BodyFraming::ContentLength(len) => {
            let mut reader =
                PrefixedReader::new(validated.buffered_body, local_read, body_read_timeout);
            reader.copy_exact(len, writer).await
        }
        Http1BodyFraming::Chunked => {
            let mut reader =
                PrefixedReader::new(validated.buffered_body, local_read, body_read_timeout);
            loop {
                let (size_line, _) = reader.read_crlf_line(MAX_HTTP_CHUNK_LINE_BYTES).await?;
                let chunk_size = parse_chunk_size_line(&size_line)?;
                if chunk_size == 0 {
                    writer.write_all(b"0\r\n").await?;
                    let mut remaining_trailer_budget = MAX_HTTP_CHUNK_TRAILER_BYTES;
                    loop {
                        let (trailer_line, wire_len) =
                            reader.read_crlf_line(remaining_trailer_budget).await?;
                        remaining_trailer_budget =
                            remaining_trailer_budget.saturating_sub(wire_len);
                        if trailer_line.is_empty() {
                            writer.write_all(b"\r\n").await?;
                            return Ok(());
                        }
                        validate_chunk_trailer_line(&trailer_line)?;
                        writer.write_all(&trailer_line).await?;
                        writer.write_all(b"\r\n").await?;
                    }
                }

                let header = format!("{chunk_size:x}\r\n");
                writer.write_all(header.as_bytes()).await?;
                reader.copy_exact(chunk_size, writer).await?;
                let crlf = reader.read_exact_2().await?;
                if &crlf != b"\r\n" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing CRLF after HTTP/1.1 chunk payload",
                    ));
                }
                writer.write_all(b"\r\n").await?;
            }
        }
    }
}

/// Splices a single validated `--http` HTTP/1.1 request over a bound `ALPN_STREAM` QUIC bi-stream,
/// unconditionally half-closing client→remote (`send.finish()`) immediately after the declared
/// request body ends while continuing to stream the complete remote→client response to EOF (`#5644`).
pub async fn splice_quic_and_http1_stream<R, W>(
    send: SendStream,
    recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    validated: ValidatedHttp1Request,
    cancel: CancellationToken,
) where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();

    let mut send_guard = ResetSendOnAbort {
        send,
        abort_flag: Arc::clone(&abort_flag),
    };
    let mut recv_guard = StopRecvOnAbort {
        recv,
        abort_flag: Arc::clone(&abort_flag),
    };

    let io_err_a = io_err_cancel.clone();
    let quic_to_local = async move {
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => return,
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    let _ = local_write.flush().await;
                    let _ = local_write.shutdown().await;
                    return;
                }
                Ok(Some(n)) => {
                    if local_write.write_all(&buf[..n]).await.is_err() {
                        io_err_a.cancel();
                        return;
                    }
                    let _ = local_write.flush().await;
                }
                Err(_) => {
                    io_err_a.cancel();
                    return;
                }
            }
        }
    };

    let io_err_b = io_err_cancel.clone();
    let local_to_quic = async move {
        let stopped = send_guard.send.stopped();
        tokio::pin!(stopped);
        let fwd_res = tokio::select! {
            biased;
            _ = io_err_b.cancelled() => return,
            stop_res = &mut stopped => {
                match stop_res {
                    Ok(_) => {
                        // Peer sent STOP_SENDING (e.g. early HTTP 413/400/401/502): exit cleanly
                        // without cancelling io_err_b so quic_to_local drains the error response!
                        return;
                    }
                    Err(_) => {
                        io_err_b.cancel();
                        return;
                    }
                }
            }
            res = forward_http1_request(&mut send_guard.send, &mut local_read, validated) => res,
        };
        match fwd_res {
            Ok(()) => {
                // Unconditionally half-close client→remote immediately after the declared
                // HTTP/1.1 request body so keep-alive / pipelined 2nd requests can never reach
                // the upstream server even if it ignores `Connection: close`.
                let _ = send_guard.send.finish();
            }
            Err(err) if is_write_stopped_io_err(&err) => {
                // Peer sent STOP_SENDING while writing request body; exit cleanly without
                // cancelling io_err_b so quic_to_local drains the early HTTP error response.
            }
            Err(_) => {
                io_err_b.cancel();
            }
        }
    };

    {
        let copy_both = async move {
            tokio::join!(quic_to_local, local_to_quic);
        };
        tokio::pin!(copy_both);

        let completed_cleanly = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            _ = &mut copy_both => !io_err_cancel.is_cancelled(),
        };

        if !completed_cleanly {
            abort_flag.store(true, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn http_mode_validator_enforces_host_origin_sec_fetch_site_and_bounds() {
        let port: u16 = 11434;

        // Valid Host forms without Origin/Sec-Fetch-Site, and with Sec-Fetch-Site: none.
        for valid in [
            format!("GET /api/tags HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: [::1]:{port}\r\nSec-Fetch-Site: none\r\n\r\n"),
            format!(
                "POST /api/generate HTTP/1.1\r\nHost: LOCALHOST:{port}\r\nSec-Fetch-Site: NONE\r\nConnection: keep-alive\r\nContent-Length: 4\r\n\r\nBODY"
            ),
        ] {
            let mut slice = valid.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            match outcome {
                HttpHeadInspectOutcome::Allowed(validated) => {
                    let s = String::from_utf8_lossy(&validated.head);
                    assert!(
                        s.contains("Connection: close\r\n\r\n"),
                        "hardened head must enforce Connection: close: {s:?}"
                    );
                    assert!(
                        !s.to_ascii_lowercase().contains("keep-alive"),
                        "keep-alive must be stripped: {s:?}"
                    );
                    if valid.ends_with("BODY") {
                        assert_eq!(validated.framing, Http1BodyFraming::ContentLength(4));
                        assert_eq!(validated.buffered_body, b"BODY");
                    } else {
                        assert_eq!(validated.framing, Http1BodyFraming::Empty);
                        assert!(validated.buffered_body.is_empty());
                    }
                }
                other => panic!("expected Allowed for {valid:?}, got {other:?}"),
            }
        }

        // Reject evil Host, wrong port, missing Host, duplicate Host, Origin,
        // Sec-Fetch-Site cross-site/same-site/same-origin, h2c PRI, obs-fold, bare LF.
        let rejected = [
            "GET / HTTP/1.1\r\nHost: evil.example:11434\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_owned(),
            "GET / HTTP/1.1\r\nUser-Agent: curl\r\n\r\n".to_owned(),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.example:{port}\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://evil.example\r\n\r\n"
            ),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin:\r\n\r\n"),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: cross-site\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-site\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Site: none\r\nSec-Fetch-Site: same-origin\r\n\r\n"
            ),
            format!("PRI * HTTP/2.0\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n folded: value\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\nOrigin: http://evil\r\n\r\n"),
        ];
        for bad in &rejected {
            let mut slice = bad.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for {bad:?}, got {outcome:?}"
            );
        }

        // Oversize (> 16 KiB) header rejected fail-closed!
        let mut oversized = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Pad: ");
        oversized.push_str(&"A".repeat(MAX_HTTP_MODE_HEAD_BYTES));
        oversized.push_str("\r\n\r\n");
        let mut slice = oversized.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::Forbidden(_)
        ));
    }

    #[tokio::test]
    async fn http_mode_rejects_ambiguous_framing_headers_fail_closed() {
        let port: u16 = 11434;
        let bad_framing = [
            // Dual Transfer-Encoding + Content-Length (CL.TE / TE.CL smuggling)
            format!(
                "POST /smuggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
            ),
            format!(
                "POST /smuggle HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
            // Duplicate conflicting Content-Length headers
            format!(
                "POST /dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello"
            ),
            format!(
                "POST /dup HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5, 10\r\n\r\nhello"
            ),
            // Invalid Content-Length syntax
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: +5\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: -1\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: abc\r\n\r\n"),
            format!("POST /badcl HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length:\r\n\r\n"),
            // Unsupported or duplicate Transfer-Encoding
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked, chunked\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: identity\r\n\r\n"
            ),
            format!(
                "POST /te HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
            // Transfer-Encoding is forbidden in HTTP/1.0
            format!(
                "POST /te10 HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
            ),
        ];

        for bad in &bad_framing {
            let mut slice = bad.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::BadRequest(_)),
                "expected BadRequest for {bad:?}, got {outcome:?}"
            );
        }
    }

    #[tokio::test]
    async fn http_mode_forwards_exact_single_request_and_drops_pipelined_second_request() {
        let port: u16 = 11434;

        // 1. GET with pipelined 2nd request in the SAME TCP write (client never closes write half).
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n\
                         GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::Empty);
            assert!(validated.buffered_body.is_empty());

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!("GET /first HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 2. POST with Content-Length (split across two writes) + pipelined 2nd request.
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\n\r\n1234"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::ContentLength(10));
            assert_eq!(validated.buffered_body, b"1234");

            client_tx
                .write_all(
                    format!(
                        "567890GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!(
                    "POST /submit HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 10\r\nConnection: close\r\n\r\n1234567890"
                )
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 3. POST with Transfer-Encoding: chunked (multi-chunk + extension + pipelined 2nd request).
        {
            let (mut client_tx, mut client_rx) = tokio::io::duplex(4096);
            client_tx
                .write_all(
                    format!(
                        "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: CHUNKED\r\n\r\n\
                         5;ext=1\r\nhello\r\n6\r\n world\r\n0;done=1\r\n\r\n\
                         GET /evil HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let validated = match read_and_validate_http1_head(
                &mut client_rx,
                HttpHostPolicy::LoopbackPort(port),
                Duration::from_secs(1),
            )
            .await
            {
                HttpHeadInspectOutcome::Allowed(v) => v,
                other => panic!("expected Allowed, got {other:?}"),
            };
            assert_eq!(validated.framing, Http1BodyFraming::Chunked);

            let (mut upstream_tx, mut upstream_rx) = tokio::io::duplex(4096);
            forward_http1_request(&mut upstream_tx, &mut client_rx, validated)
                .await
                .unwrap();
            upstream_tx.shutdown().await.unwrap();

            let mut received = Vec::new();
            upstream_rx.read_to_end(&mut received).await.unwrap();
            let got = String::from_utf8(received).unwrap();
            assert_eq!(
                got,
                format!(
                    "POST /chunked HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                     5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
                )
            );
            assert!(!got.contains("/evil"));
            drop(client_tx);
        }

        // 4. Malformed chunked framing (bare LF, oversized chunk line, forbidden Host trailer) fails closed.
        for bad_chunked in [
            b"5\nhello\r\n0\r\n\r\n".to_vec(),
            b"5\r\nhelloXX0\r\n\r\n".to_vec(),
            b"0\r\nHost: evil.example\r\n\r\n".to_vec(),
            {
                let mut v = vec![b'a'; MAX_HTTP_CHUNK_LINE_BYTES + 16];
                v.extend_from_slice(b"\r\n");
                v
            },
        ] {
            let mut empty_tail: &[u8] = b"";
            let validated = ValidatedHttp1Request {
                head: format!(
                    "POST /bad HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
                framing: Http1BodyFraming::Chunked,
                buffered_body: bad_chunked,
            };
            let mut sink = Vec::new();
            assert!(
                forward_http1_request(&mut sink, &mut empty_tail, validated)
                    .await
                    .is_err(),
                "malformed chunked stream must fail closed"
            );
        }
    }

    #[tokio::test]
    async fn sec_p1_4_http_host_policy_unix_socket_alignment_and_body_timeout() {
        // 1. HttpHostPolicy::UnixSocket accepts strictly loopback/localhost authorities.
        for valid_host in [
            "localhost",
            "LOCALHOST",
            "localhost:11434",
            "127.0.0.1",
            "127.0.0.1:8080",
            "[::1]",
            "[::1]:65535",
            "localhost:1",
        ] {
            let req = format!("GET /api/tags HTTP/1.1\r\nHost: {valid_host}\r\n\r\n");
            let mut slice = req.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Allowed(_)),
                "expected Allowed for UDS Host {valid_host:?}, got {outcome:?}"
            );
        }

        for bad_host in [
            "evil.example",
            "evil.example:8080",
            "127.0.0.2",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:080",
            "localhost:",
            "localhost.",
            "::1",
            "[::ffff:127.0.0.1]",
            "user@localhost",
            "localhost/foo",
        ] {
            let req = format!("GET / HTTP/1.1\r\nHost: {bad_host}\r\n\r\n");
            let mut slice = req.as_bytes();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for UDS Host {bad_host:?}, got {outcome:?}"
            );
        }

        // 2. Origin-form target, ASCII-only, Upgrade / Connection: upgrade, and 100-header cap.
        for bad_req in [
            b"GET http://localhost/api/tags HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET /caf\xc3\xa9 HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Note: caf\xc3\xa9\r\n\r\n".to_vec(),
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n\r\n".to_vec(),
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\n\r\n"
                .to_vec(),
        ] {
            let mut slice = bad_req.as_slice();
            let outcome = read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await;
            assert!(
                matches!(outcome, HttpHeadInspectOutcome::Forbidden(_)),
                "expected Forbidden for {:?}, got {outcome:?}",
                String::from_utf8_lossy(&bad_req)
            );
        }

        // 100 headers allowed (1 Host + 99 custom), 101 headers rejected!
        let mut ok_100 = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..99 {
            ok_100.push_str(&format!("X-H{i}: v\r\n"));
        }
        ok_100.push_str("\r\n");
        let mut slice = ok_100.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::Allowed(_)
        ));

        let mut bad_101 = String::from("GET / HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..100 {
            bad_101.push_str(&format!("X-H{i}: v\r\n"));
        }
        bad_101.push_str("\r\n");
        let mut slice = bad_101.as_bytes();
        assert!(matches!(
            read_and_validate_http1_head(
                &mut slice,
                HttpHostPolicy::UnixSocket,
                Duration::from_secs(1),
            )
            .await,
            HttpHeadInspectOutcome::BadRequest(_)
        ));

        // 3. Body slowloris timeout in `forward_http1_request_with_timeout`.
        let (_client_tx_stalled, mut client_rx) = tokio::io::duplex(4096);
        let validated = ValidatedHttp1Request {
            head: b"POST /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                .to_vec(),
            framing: Http1BodyFraming::ContentLength(100),
            buffered_body: Vec::new(),
        };
        let mut sink = Vec::new();
        let err = forward_http1_request_with_timeout(
            &mut sink,
            &mut client_rx,
            validated,
            Duration::from_millis(80),
        )
        .await
        .expect_err("stalled body read must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
