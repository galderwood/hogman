//! Shared strict pre-`hyper` HTTP/1.1 request-head validator and [`PrefixedIo`] adapter
//! (`#5644`, `Sec P1-4`, `#5776`).
//!
//! Enforces anti-smuggling, header-bound, and optional loopback `Host` / browser CSRF checks
//! on raw HTTP/1.1 request head bytes strictly BEFORE dialing an upstream or handing bytes off
//! to `hyper` (so `hyper` cannot silently normalize dual `Content-Length`, strip `Content-Length`
//! on `CL+TE`, or accept compound `Transfer-Encoding` tokens).

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

/// Default maximum number of HTTP/1.1 request headers accepted (`100`).
pub const DEFAULT_MAX_HTTP1_HEADERS: usize = 100;

/// Returns `true` iff `b` is a valid HTTP token character (`tchar`, RFC 9110 §5.6.2).
#[inline]
pub fn is_http_tchar(b: u8) -> bool {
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

/// Finds the byte offset of the first `\r\n\r\n` terminator in `buf`.
#[inline]
pub fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// `Host` header authority policy enforced on local client-side `--http` forwarders.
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

/// Configuration policy for [`validate_raw_http1_head`] and [`read_and_prevalidate_http1_head`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http1PrevalidatePolicy {
    /// Maximum raw request head size in bytes including terminating `\r\n\r\n`.
    pub max_head_bytes: usize,
    /// Maximum number of HTTP/1.1 headers allowed.
    pub max_headers: usize,
    /// Whether `HTTP/1.0` requests (without `Transfer-Encoding`) are accepted alongside `HTTP/1.1`.
    pub allow_http10: bool,
    /// Optional loopback `Host` header authority check (set on client-side `--http` forwarders).
    pub host_policy: Option<HttpHostPolicy>,
    /// Reject browser CSRF headers (`Origin`, duplicate or non-`none` `Sec-Fetch-Site`).
    pub reject_browser_csrf: bool,
    /// Optional declared `Content-Length` upper bound (`413 Payload Too Large` when exceeded).
    pub max_body_bytes: Option<u64>,
}

impl Http1PrevalidatePolicy {
    /// Strict policy for client-side `ALPN_STREAM` `--http` local forwarders (`#5644` / `Sec P1-4`).
    pub const fn client_forwarder(host_policy: HttpHostPolicy, max_head_bytes: usize) -> Self {
        Self {
            max_head_bytes,
            max_headers: DEFAULT_MAX_HTTP1_HEADERS,
            allow_http10: true,
            host_policy: Some(host_policy),
            reject_browser_csrf: true,
            max_body_bytes: None,
        }
    }

    /// Strict policy for host-side `ALPN_STREAM` `http_identity` bridges (`#5776`).
    pub const fn host_identity(max_head_bytes: usize, max_body_bytes: u64) -> Self {
        Self {
            max_head_bytes,
            max_headers: DEFAULT_MAX_HTTP1_HEADERS,
            allow_http10: false,
            host_policy: None,
            reject_browser_csrf: false,
            max_body_bytes: Some(max_body_bytes),
        }
    }
}

/// Structured rejection reason returned by [`validate_raw_http1_head`] /
/// [`read_and_prevalidate_http1_head`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http1HeadError {
    /// Ambiguous or invalid `Content-Length` / `Transfer-Encoding` framing (`400 Bad Request`).
    BadFraming(&'static str),
    /// Header count exceeded `policy.max_headers` (`400` on client forwarder; `431` on hostd).
    TooManyHeaders,
    /// Head byte length exceeded `policy.max_head_bytes` (`403` on client forwarder; `431` on hostd).
    HeadTooLarge,
    /// Reading the complete head exceeded the configured timeout (`403` on client; `408` on hostd).
    HeadTimeout,
    /// Declared `Content-Length` exceeded `policy.max_body_bytes` (`413 Payload Too Large`).
    PayloadTooLarge,
    /// Syntax, byte-safety, method, URI, `Upgrade`, `Host`, `Origin`, or `Sec-Fetch-Site` failure
    /// (`403 Forbidden` on client forwarder; `400 Bad Request` on hostd).
    PolicyRejected(&'static str),
}

impl Http1HeadError {
    /// Short static diagnostic description safe for logging or plain-text error responses.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::BadFraming(r) | Self::PolicyRejected(r) => r,
            Self::TooManyHeaders => "too many HTTP headers",
            Self::HeadTooLarge => "HTTP request head exceeds maximum size",
            Self::HeadTimeout => "HTTP request header read timed out",
            Self::PayloadTooLarge => "request body exceeds max_body_bytes",
        }
    }
}

/// Result of [`read_and_prevalidate_http1_head`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http1PrevalidateOutcome {
    /// Raw bytes already read from the stream (head + `\r\n\r\n` + any prefetched body bytes),
    /// ready to replay into `hyper` via [`PrefixedIo`].
    Valid(Vec<u8>),
    /// Peer closed cleanly before sending any bytes.
    EmptyEof,
    /// Caller's cancellation token fired while reading the head.
    Cancelled,
    /// Request failed pre-validation before any upstream dial.
    Rejected(Http1HeadError),
}

/// Checks whether an incomplete head buffer (containing no `\r\n\r\n` yet) already contains
/// forbidden bytes (`NUL`, bare `LF`, bare `CR`, control characters, or non-ASCII octets).
fn incomplete_head_has_invalid_bytes(buf: &[u8]) -> bool {
    for (idx, &b) in buf.iter().enumerate() {
        if b == 0 || b >= 0x7F {
            return true;
        }
        if b == b'\n' && (idx == 0 || buf[idx - 1] != b'\r') {
            return true;
        }
        if b == b'\r' && idx + 1 < buf.len() && buf[idx + 1] != b'\n' {
            return true;
        }
        if b < 0x20 && b != b'\r' && b != b'\n' && b != b'\t' {
            return true;
        }
    }
    false
}

/// Strictly validates raw HTTP/1.1 request head bytes (excluding the terminating `\r\n\r\n`)
/// against anti-smuggling, syntax, framing, and optional loopback `Host` / CSRF rules.
pub fn validate_raw_http1_head(
    head_without_terminator: &[u8],
    policy: &Http1PrevalidatePolicy,
) -> Result<(), Http1HeadError> {
    if head_without_terminator.is_empty() {
        return Err(Http1HeadError::PolicyRejected("empty HTTP request head"));
    }

    // Strictly verify ASCII-only (< 0x7F), zero NUL, zero control chars (except HTAB),
    // and zero bare CR / bare LF.
    for (idx, &b) in head_without_terminator.iter().enumerate() {
        if b == 0 {
            return Err(Http1HeadError::PolicyRejected(
                "NUL byte in HTTP request head",
            ));
        }
        if b >= 0x7F {
            return Err(Http1HeadError::PolicyRejected(
                "non-ASCII or DEL byte in HTTP request head",
            ));
        }
        if b == b'\r' {
            if head_without_terminator.get(idx + 1) != Some(&b'\n') {
                return Err(Http1HeadError::PolicyRejected(
                    "bare CR in HTTP request head",
                ));
            }
            continue;
        }
        if b == b'\n' {
            if idx == 0 || head_without_terminator[idx - 1] != b'\r' {
                return Err(Http1HeadError::PolicyRejected(
                    "bare LF in HTTP request head",
                ));
            }
            continue;
        }
        if b < 0x20 && b != b'\t' {
            return Err(Http1HeadError::PolicyRejected(
                "control character in HTTP request head",
            ));
        }
    }

    let head_str = std::str::from_utf8(head_without_terminator)
        .map_err(|_| Http1HeadError::PolicyRejected("non-UTF-8 HTTP request head"))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(Http1HeadError::PolicyRejected("missing HTTP request line"))?;

    let mut req_parts = request_line.split(' ');
    let method = req_parts
        .next()
        .ok_or(Http1HeadError::PolicyRejected("missing HTTP method"))?;
    let target = req_parts
        .next()
        .ok_or(Http1HeadError::PolicyRejected("missing HTTP target"))?;
    let version = req_parts
        .next()
        .ok_or(Http1HeadError::PolicyRejected("missing HTTP version"))?;
    if req_parts.next().is_some() {
        return Err(Http1HeadError::PolicyRejected(
            "malformed HTTP request line",
        ));
    }
    if method.is_empty()
        || !method.bytes().all(is_http_tchar)
        || method == "PRI"
        || method == "CONNECT"
    {
        return Err(Http1HeadError::PolicyRejected(
            "forbidden or invalid HTTP method",
        ));
    }

    // Require strict origin-form target starting with '/' (blocks absolute-form `http://...`,
    // authority-form `host:port`, and asterisk-form `*` Host bypasses).
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(Http1HeadError::PolicyRejected(
            "HTTP request target must be origin-form starting with '/'",
        ));
    }

    let version_ok = version == "HTTP/1.1" || (policy.allow_http10 && version == "HTTP/1.0");
    if !version_ok {
        return Err(Http1HeadError::PolicyRejected("unsupported HTTP version"));
    }

    let mut header_count: usize = 0;
    let mut host_count: usize = 0;
    let mut sec_fetch_site_count: usize = 0;
    let mut content_length_count: usize = 0;
    let mut declared_content_length: Option<u64> = None;
    let mut transfer_encoding_count: usize = 0;

    for line in lines {
        header_count = header_count.saturating_add(1);
        if header_count > policy.max_headers {
            return Err(Http1HeadError::TooManyHeaders);
        }
        if line.is_empty() {
            return Err(Http1HeadError::PolicyRejected(
                "empty line inside HTTP headers",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(Http1HeadError::PolicyRejected(
                "obs-fold header continuation is forbidden",
            ));
        }
        let Some((name, raw_val)) = line.split_once(':') else {
            return Err(Http1HeadError::PolicyRejected("malformed HTTP header line"));
        };
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(Http1HeadError::PolicyRejected("invalid HTTP header name"));
        }
        let val = raw_val.trim_matches([' ', '\t']);
        if val.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F) {
            return Err(Http1HeadError::PolicyRejected(
                "control or non-ASCII character in HTTP header value",
            ));
        }

        if name.eq_ignore_ascii_case("host") {
            host_count = host_count.saturating_add(1);
            if host_count > 1 {
                return Err(Http1HeadError::PolicyRejected("duplicate Host header"));
            }
            if let Some(hp) = policy.host_policy
                && !hp.is_allowed_host(val)
            {
                return Err(Http1HeadError::PolicyRejected(
                    "Host header does not match allowed loopback authority",
                ));
            }
        } else if name.eq_ignore_ascii_case("upgrade") {
            return Err(Http1HeadError::PolicyRejected(
                "Upgrade header is forbidden",
            ));
        } else if name.eq_ignore_ascii_case("connection") {
            if val
                .split(',')
                .any(|tok| tok.trim_matches([' ', '\t']).eq_ignore_ascii_case("upgrade"))
            {
                return Err(Http1HeadError::PolicyRejected(
                    "Connection: upgrade is forbidden",
                ));
            }
        } else if policy.reject_browser_csrf && name.eq_ignore_ascii_case("origin") {
            return Err(Http1HeadError::PolicyRejected("Origin header is forbidden"));
        } else if policy.reject_browser_csrf && name.eq_ignore_ascii_case("sec-fetch-site") {
            sec_fetch_site_count = sec_fetch_site_count.saturating_add(1);
            if sec_fetch_site_count > 1 {
                return Err(Http1HeadError::PolicyRejected(
                    "duplicate Sec-Fetch-Site header",
                ));
            }
            if !val.eq_ignore_ascii_case("none") {
                return Err(Http1HeadError::PolicyRejected(
                    "Sec-Fetch-Site must be absent or none",
                ));
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length_count = content_length_count.saturating_add(1);
            if content_length_count > 1 {
                return Err(Http1HeadError::BadFraming(
                    "multiple Content-Length headers are forbidden",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Http1HeadError::BadFraming(
                    "invalid or comma-separated Content-Length header",
                ));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| Http1HeadError::BadFraming("Content-Length overflow"))?;
            declared_content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if version != "HTTP/1.1" {
                return Err(Http1HeadError::BadFraming(
                    "Transfer-Encoding is only valid in HTTP/1.1",
                ));
            }
            transfer_encoding_count = transfer_encoding_count.saturating_add(1);
            if transfer_encoding_count > 1 {
                return Err(Http1HeadError::BadFraming(
                    "duplicate Transfer-Encoding header is forbidden",
                ));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(Http1HeadError::BadFraming(
                    "unsupported Transfer-Encoding (only single chunked is allowed)",
                ));
            }
        }
    }

    if host_count != 1 {
        return Err(Http1HeadError::PolicyRejected("missing Host header"));
    }
    if content_length_count > 0 && transfer_encoding_count > 0 {
        return Err(Http1HeadError::BadFraming(
            "ambiguous Transfer-Encoding and Content-Length headers",
        ));
    }
    if let (Some(cl), Some(cap)) = (declared_content_length, policy.max_body_bytes)
        && cl > cap
    {
        return Err(Http1HeadError::PayloadTooLarge);
    }

    Ok(())
}

/// Reads up to `policy.max_head_bytes` within `timeout` (cancellable via `cancel`) and runs
/// [`validate_raw_http1_head`] BEFORE any upstream dial or `hyper` handoff.
pub async fn read_and_prevalidate_http1_head<R: AsyncRead + Unpin>(
    reader: &mut R,
    policy: &Http1PrevalidatePolicy,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Http1PrevalidateOutcome {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 4096];

    loop {
        if let Some(pos) = find_crlf_crlf(&buf) {
            let head_end = pos + 4;
            if head_end > policy.max_head_bytes {
                return Http1PrevalidateOutcome::Rejected(Http1HeadError::HeadTooLarge);
            }
            return match validate_raw_http1_head(&buf[..pos], policy) {
                Ok(()) => Http1PrevalidateOutcome::Valid(buf),
                Err(err) => Http1PrevalidateOutcome::Rejected(err),
            };
        }

        if incomplete_head_has_invalid_bytes(&buf) {
            return Http1PrevalidateOutcome::Rejected(Http1HeadError::PolicyRejected(
                "malformed HTTP/1.1 request head",
            ));
        }

        if buf.len() >= policy.max_head_bytes {
            return Http1PrevalidateOutcome::Rejected(Http1HeadError::HeadTooLarge);
        }

        let max_read = (policy.max_head_bytes - buf.len()).min(tmp.len());
        let read_res = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Http1PrevalidateOutcome::Cancelled,
            res = tokio::time::timeout_at(deadline, reader.read(&mut tmp[..max_read])) => res,
        };

        match read_res {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return Http1PrevalidateOutcome::EmptyEof;
                }
                return Http1PrevalidateOutcome::Rejected(Http1HeadError::PolicyRejected(
                    "truncated HTTP request head",
                ));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => {
                if cancel.is_cancelled() {
                    return Http1PrevalidateOutcome::Cancelled;
                }
                return Http1PrevalidateOutcome::EmptyEof;
            }
            Err(_) => return Http1PrevalidateOutcome::Rejected(Http1HeadError::HeadTimeout),
        }
    }
}

/// Replays pre-validated request head bytes (plus any prefetched body prefix) before delegating
/// seamlessly to the underlying [`AsyncRead`] + [`AsyncWrite`] transport.
pub struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: fmt::Debug> fmt::Debug for PrefixedIo<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrefixedIo")
            .field("remaining_prefix", &self.prefix.len().saturating_sub(self.pos))
            .field("inner", &self.inner)
            .finish()
    }
}

impl<S> PrefixedIo<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = self.prefix.len() - self.pos;
            let take = avail.min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
