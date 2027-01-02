//! Strict 5-byte half-close framing protocol (`win_stdio_v1`) and `AsyncRead + AsyncWrite`
//! wrapper ([`FramedWinPipeIo`]) for Windows named-pipe stream upgrade sessions (`I-156`,
//! Wave 4B-1).
//!
//! Why this exists:
//! - On Unix, `UnixStream` supports kernel half-close (`shutdown(SHUT_WR)`).
//! - On Windows, Win32 Named Pipes have no half-close primitive (`NamedPipe::poll_shutdown`
//!   is a no-op flush). Without explicit EOF framing, write-side EOF either hangs the peer
//!   or tears down the entire bidirectional pipe before pending response bytes drain.
//! - Therefore, on Windows named-pipe stream upgrades (`stream_dial` stdio and
//!   `ephemeral_stream_{listen,accept,dial}`), both sides wrap payload chunks in a 5-byte frame:
//!   - `0x01 || u32_be(len) || payload[len]` (`DATA`, strictly `1 <= len <= 65_536`)
//!   - `0x02 || 0u32_be` (`WRITE_EOF`, strictly `len == 0`)
//! - Compiled unconditionally on ALL platforms (Linux, macOS, Windows) with
//!   `#![forbid(unsafe_code)]` so cross-platform unit tests exercise every state transition.

#![forbid(unsafe_code)]

use std::fmt;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Canonical framing identifier negotiated on Unix upgraded IPC streams.
pub const IPC_FRAMING_RAW: &str = "raw";

/// Canonical framing identifier negotiated on Windows named-pipe upgraded IPC streams.
pub const IPC_FRAMING_WIN_STDIO_V1: &str = "win_stdio_v1";

/// Frame kind byte for payload data (`1 <= len <= MAX_WIN_STDIO_FRAME_BYTES`).
pub const FRAME_DATA: u8 = 0x01;

/// Frame kind byte signaling write-side EOF (equivalent to `shutdown(SHUT_WR)`, `len == 0`).
pub const FRAME_WRITE_EOF: u8 = 0x02;

/// Fixed frame header size in bytes (`1-byte kind + 4-byte big-endian u32 length`).
pub const FRAME_HEADER_LEN: usize = 5;

/// Strict maximum payload size per `DATA` frame (`64 KiB`).
pub const MAX_WIN_STDIO_FRAME_BYTES: usize = 65_536;

/// Decoded frame on the Windows named-pipe half-close stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinStdioFrame {
    /// Non-empty payload bytes (`1..=MAX_WIN_STDIO_FRAME_BYTES`).
    Data(Vec<u8>),
    /// Explicit write-side EOF (`len == 0`).
    WriteEof,
}

/// Returns `true` if `err` represents a clean named-pipe/transport disconnect at frame boundary.
pub fn is_pipe_eof_err(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_BROKEN_PIPE (109) / ERROR_NO_DATA (232)
        if matches!(err.raw_os_error(), Some(109 | 232)) {
            return true;
        }
    }
    false
}

/// Encodes and flushes a single `DATA` frame (`1 <= payload.len() <= MAX_WIN_STDIO_FRAME_BYTES`).
pub async fn write_data_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    if payload.is_empty() || payload.len() > MAX_WIN_STDIO_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "DATA frame length {} out of bounds (expected 1..={MAX_WIN_STDIO_FRAME_BYTES})",
                payload.len()
            ),
        ));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.push(FRAME_DATA);
    frame.extend_from_slice(&len_be);
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// Encodes and flushes a single `WRITE_EOF` frame (`0x02 || 0u32_be`).
pub async fn write_eof_frame<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    const EOF_FRAME: [u8; FRAME_HEADER_LEN] = [FRAME_WRITE_EOF, 0, 0, 0, 0];
    writer.write_all(&EOF_FRAME).await?;
    writer.flush().await
}

/// Strict fail-closed state-machine decoder for the 5-byte `win_stdio_v1` framing protocol.
///
/// Tracks `eof_seen` so any `DATA` frame, duplicate `WRITE_EOF`, unknown tag, or trailing bytes
/// after `WRITE_EOF` immediately fail closed with [`io::ErrorKind::InvalidData`].
#[derive(Debug, Default)]
pub struct WinStdioFrameDecoder {
    eof_seen: bool,
}

impl WinStdioFrameDecoder {
    /// Creates a fresh decoder expecting `DATA` frames followed by at most one `WRITE_EOF`.
    pub const fn new() -> Self {
        Self { eof_seen: false }
    }

    /// Returns `true` once a valid `WRITE_EOF` frame has been decoded.
    pub const fn eof_seen(&self) -> bool {
        self.eof_seen
    }

    /// Reads and strictly validates the next frame from `reader`.
    pub async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<Option<WinStdioFrame>> {
        use tokio::io::AsyncReadExt as _;

        let mut hdr = [0u8; FRAME_HEADER_LEN];
        let mut filled = 0usize;
        while filled < FRAME_HEADER_LEN {
            match reader.read(&mut hdr[filled..]).await {
                Ok(0) => {
                    if filled == 0 {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "truncated Windows stdio frame header ({filled}/{FRAME_HEADER_LEN} bytes)"
                        ),
                    ));
                }
                Ok(n) => filled += n,
                Err(err) if is_pipe_eof_err(&err) => {
                    if filled == 0 {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "truncated Windows stdio frame header before pipe close ({filled}/{FRAME_HEADER_LEN} bytes)"
                        ),
                    ));
                }
                Err(err) => return Err(err),
            }
        }

        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;

        if self.eof_seen {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                match tag {
                    FRAME_DATA => "protocol violation: DATA frame received after WRITE_EOF",
                    FRAME_WRITE_EOF => "protocol violation: duplicate WRITE_EOF frame",
                    _ => "protocol violation: unknown frame tag received after WRITE_EOF",
                },
            ));
        }

        match tag {
            FRAME_DATA => {
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "protocol violation: DATA frame length must be >= 1",
                    ));
                }
                if len > MAX_WIN_STDIO_FRAME_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "protocol violation: DATA frame length {len} exceeds maximum {MAX_WIN_STDIO_FRAME_BYTES}"
                        ),
                    ));
                }
                let mut payload = vec![0u8; len];
                let mut read_so_far = 0usize;
                while read_so_far < len {
                    match reader.read(&mut payload[read_so_far..]).await {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "truncated Windows stdio DATA frame payload ({read_so_far}/{len} bytes)"
                                ),
                            ));
                        }
                        Ok(n) => read_so_far += n,
                        Err(err) if is_pipe_eof_err(&err) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "truncated Windows stdio DATA frame payload before pipe close ({read_so_far}/{len} bytes)"
                                ),
                            ));
                        }
                        Err(err) => return Err(err),
                    }
                }
                Ok(Some(WinStdioFrame::Data(payload)))
            }
            FRAME_WRITE_EOF => {
                if len != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "protocol violation: WRITE_EOF frame must have length 0 (got {len})"
                        ),
                    ));
                }
                self.eof_seen = true;
                Ok(Some(WinStdioFrame::WriteEof))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("protocol violation: unknown Windows stdio frame tag 0x{other:02x}"),
            )),
        }
    }
}

#[derive(Debug)]
enum FramedReadState {
    Header { buf: [u8; FRAME_HEADER_LEN], filled: usize },
    Payload { remaining: usize },
    EofSeen,
    Failed,
}

/// Cross-platform `AsyncRead + AsyncWrite` adapter implementing the 5-byte `win_stdio_v1`
/// half-close framing protocol over any underlying bidirectional stream `S`.
///
/// Key invariants:
/// - `poll_shutdown` emits a single `WRITE_EOF` frame (`0x02 || 0u32_be`) and flushes `inner`
///   WITHOUT shutting down `inner`, preserving full-duplex reads after local write half-close.
/// - `poll_write` automatically chunks buffers larger than `64 KiB` (`MAX_WIN_STDIO_FRAME_BYTES`)
///   and rejects writes after `poll_shutdown` with `io::ErrorKind::BrokenPipe`.
/// - `poll_read` transparently decodes any `buffered_prefix` bytes read ahead behind a JSON
///   handshake line before reading from `inner`, enforces the strict fail-closed header/length
///   state machine (`InvalidData` on any violation), and returns clean EOF (`0` bytes) on
///   `WRITE_EOF` or clean frame-boundary transport EOF.
pub struct FramedWinPipeIo<S> {
    inner: S,
    prefix: Vec<u8>,
    prefix_pos: usize,
    read_state: FramedReadState,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_eof_queued: bool,
    write_eof_sent: bool,
}

impl<S> fmt::Debug for FramedWinPipeIo<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedWinPipeIo")
            .field("prefix_remaining", &(self.prefix.len().saturating_sub(self.prefix_pos)))
            .field("read_state", &self.read_state)
            .field("write_pending", &(self.write_buf.len().saturating_sub(self.write_pos)))
            .field("write_eof_queued", &self.write_eof_queued)
            .field("write_eof_sent", &self.write_eof_sent)
            .finish_non_exhaustive()
    }
}

impl<S> FramedWinPipeIo<S> {
    /// Wraps `inner` with an empty pre-read prefix buffer.
    pub fn new(inner: S) -> Self {
        Self::with_buffered_prefix(inner, Vec::new())
    }

    /// Wraps `inner`, decoding any already-buffered framed bytes in `buffered_prefix` first.
    pub fn with_buffered_prefix(inner: S, buffered_prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix: buffered_prefix,
            prefix_pos: 0,
            read_state: FramedReadState::Header {
                buf: [0u8; FRAME_HEADER_LEN],
                filled: 0,
            },
            write_buf: Vec::new(),
            write_pos: 0,
            write_eof_queued: false,
            write_eof_sent: false,
        }
    }

    /// Returns `true` once a remote `WRITE_EOF` frame (or clean EOF) has been observed.
    pub const fn read_eof_seen(&self) -> bool {
        matches!(self.read_state, FramedReadState::EofSeen)
    }

    /// Returns `true` once `WRITE_EOF` has been written and flushed via `poll_shutdown`.
    pub const fn write_eof_sent(&self) -> bool {
        self.write_eof_sent
    }

    /// Consumes the wrapper and returns the underlying transport `S`.
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
    ) -> Poll<io::Result<usize>>
    where
        S: AsyncRead + Unpin,
    {
        if self.prefix_pos < self.prefix.len() {
            let avail = &self.prefix[self.prefix_pos..];
            let n = avail.len().min(dst.len());
            dst[..n].copy_from_slice(&avail[..n]);
            self.prefix_pos += n;
            if self.prefix_pos == self.prefix.len() {
                self.prefix.clear();
                self.prefix_pos = 0;
            }
            return Poll::Ready(Ok(n));
        }

        let mut rb = ReadBuf::new(dst);
        match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write framed Windows pipe bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FramedWinPipeIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            match this.read_state {
                FramedReadState::EofSeen => return Poll::Ready(Ok(())),
                FramedReadState::Failed => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Windows stdio framed stream entered failed state after protocol violation",
                    )));
                }
                FramedReadState::Header {
                    buf: mut buf_hdr,
                    mut filled,
                } => {
                    while filled < FRAME_HEADER_LEN {
                        match this.poll_read_raw(cx, &mut buf_hdr[filled..FRAME_HEADER_LEN]) {
                            Poll::Pending => {
                                this.read_state = FramedReadState::Header {
                                    buf: buf_hdr,
                                    filled,
                                };
                                return Poll::Pending;
                            }
                            Poll::Ready(Ok(0)) => {
                                if filled == 0 {
                                    this.read_state = FramedReadState::EofSeen;
                                    return Poll::Ready(Ok(()));
                                }
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "truncated Windows stdio frame header ({filled}/{FRAME_HEADER_LEN} bytes)"
                                    ),
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                filled += n;
                            }
                            Poll::Ready(Err(err)) if is_pipe_eof_err(&err) => {
                                if filled == 0 {
                                    this.read_state = FramedReadState::EofSeen;
                                    return Poll::Ready(Ok(()));
                                }
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "truncated Windows stdio frame header before pipe close ({filled}/{FRAME_HEADER_LEN} bytes)"
                                    ),
                                )));
                            }
                            Poll::Ready(Err(err)) => {
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(err));
                            }
                        }
                    }

                    let tag = buf_hdr[0];
                    let len = u32::from_be_bytes([buf_hdr[1], buf_hdr[2], buf_hdr[3], buf_hdr[4]])
                        as usize;

                    match tag {
                        FRAME_DATA => {
                            if len == 0 {
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "protocol violation: DATA frame length must be >= 1",
                                )));
                            }
                            if len > MAX_WIN_STDIO_FRAME_BYTES {
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "protocol violation: DATA frame length {len} exceeds maximum {MAX_WIN_STDIO_FRAME_BYTES}"
                                    ),
                                )));
                            }
                            this.read_state = FramedReadState::Payload { remaining: len };
                        }
                        FRAME_WRITE_EOF => {
                            if len != 0 {
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "protocol violation: WRITE_EOF frame must have length 0 (got {len})"
                                    ),
                                )));
                            }
                            if this.prefix_pos < this.prefix.len() {
                                this.read_state = FramedReadState::Failed;
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "protocol violation: trailing framed bytes buffered after WRITE_EOF",
                                )));
                            }
                            this.read_state = FramedReadState::EofSeen;
                            return Poll::Ready(Ok(()));
                        }
                        other => {
                            this.read_state = FramedReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "protocol violation: unknown Windows stdio frame tag 0x{other:02x}"
                                ),
                            )));
                        }
                    }
                }
                FramedReadState::Payload { remaining } => {
                    let to_read = remaining.min(buf.remaining());
                    let mut tmp = [0u8; 16 * 1024];
                    let chunk = to_read.min(tmp.len());
                    match this.poll_read_raw(cx, &mut tmp[..chunk]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => {
                            this.read_state = FramedReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "truncated Windows stdio DATA frame payload ({remaining} bytes remaining)"
                                ),
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            buf.put_slice(&tmp[..n]);
                            let left = remaining - n;
                            if left == 0 {
                                this.read_state = FramedReadState::Header {
                                    buf: [0u8; FRAME_HEADER_LEN],
                                    filled: 0,
                                };
                            } else {
                                this.read_state = FramedReadState::Payload { remaining: left };
                            }
                            return Poll::Ready(Ok(()));
                        }
                        Poll::Ready(Err(err)) if is_pipe_eof_err(&err) => {
                            this.read_state = FramedReadState::Failed;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "truncated Windows stdio DATA frame payload before pipe close ({remaining} bytes remaining)"
                                ),
                            )));
                        }
                        Poll::Ready(Err(err)) => {
                            this.read_state = FramedReadState::Failed;
                            return Poll::Ready(Err(err));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FramedWinPipeIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_eof_queued {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write to FramedWinPipeIo after shutdown (WRITE_EOF)",
            )));
        }
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let n = buf.len().min(MAX_WIN_STDIO_FRAME_BYTES);
        let len_be = (n as u32).to_be_bytes();
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf.reserve(FRAME_HEADER_LEN + n);
        this.write_buf.push(FRAME_DATA);
        this.write_buf.extend_from_slice(&len_be);
        this.write_buf.extend_from_slice(&buf[..n]);

        // Best-effort immediate write into `inner`; if `Pending`, bytes remain buffered in
        // `write_buf` and will be drained on the next `poll_write`, `poll_flush`, or `poll_shutdown`.
        if let Poll::Ready(Err(err)) = this.poll_drain_write_buf(cx) {
            return Poll::Ready(Err(err));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_eof_sent {
            return Poll::Ready(Ok(()));
        }
        if !this.write_eof_queued {
            match this.poll_drain_write_buf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => {}
            }
            this.write_buf
                .extend_from_slice(&[FRAME_WRITE_EOF, 0, 0, 0, 0]);
            this.write_eof_queued = true;
        }
        match this.poll_drain_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                // Intentionally do NOT call `inner.poll_shutdown(cx)` so the read direction
                // stays 100% open for full-duplex half-close draining.
                this.write_eof_sent = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn encode_raw_frame(tag: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn framed_win_pipe_io_bidirectional_half_close_and_large_chunking() {
        let (a_raw, b_raw) = tokio::io::duplex(4096);
        let mut a = FramedWinPipeIo::new(a_raw);
        let mut b = FramedWinPipeIo::new(b_raw);

        // Send > 64 KiB (150 KiB) from A to B, then half-close A's write side.
        let large: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let large_expected = large.clone();

        let b_task = tokio::spawn(async move {
            let mut got = Vec::new();
            b.read_to_end(&mut got).await.expect("b read_to_end");
            assert!(b.read_eof_seen(), "B must observe clean WRITE_EOF");
            assert_eq!(got, large_expected);

            // After observing A's half-close, B MUST still be able to reply cleanly!
            b.write_all(b"reply-after-half-close")
                .await
                .expect("b write reply");
            b.shutdown().await.expect("b shutdown");
            assert!(b.write_eof_sent());
        });

        a.write_all(&large).await.expect("a write large");
        a.shutdown().await.expect("a shutdown");
        assert!(a.write_eof_sent());

        // Writing after shutdown MUST fail with BrokenPipe.
        let err = a.write_all(b"late").await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);

        // A still reads B's response to clean EOF after A shut down writes!
        let mut reply = Vec::new();
        a.read_to_end(&mut reply).await.expect("a read reply");
        assert_eq!(reply, b"reply-after-half-close");
        assert!(a.read_eof_seen());

        b_task.await.unwrap();
    }

    #[tokio::test]
    async fn framed_win_pipe_io_drains_buffered_prefix_before_inner() {
        let mut prefix = Vec::new();
        write_data_frame(&mut prefix, b"BANNER:").await.unwrap();

        let (client_raw, mut server_raw) = tokio::io::duplex(1024);
        let mut client = FramedWinPipeIo::with_buffered_prefix(client_raw, prefix);

        let srv = tokio::spawn(async move {
            write_data_frame(&mut server_raw, b"BODY").await.unwrap();
            write_eof_frame(&mut server_raw).await.unwrap();
        });

        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"BANNER:BODY");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn framed_win_pipe_io_rejects_protocol_violations_fail_closed() {
        let bad_cases: Vec<(&str, Vec<u8>)> = vec![
            ("unknown_tag", encode_raw_frame(0x99, 0, b"")),
            ("data_len_zero", encode_raw_frame(FRAME_DATA, 0, b"")),
            (
                "data_len_oversize",
                encode_raw_frame(FRAME_DATA, (MAX_WIN_STDIO_FRAME_BYTES as u32) + 1, b"x"),
            ),
            (
                "eof_len_nonzero",
                encode_raw_frame(FRAME_WRITE_EOF, 1, b"x"),
            ),
            ("truncated_header", vec![FRAME_DATA, 0, 0]),
            ("truncated_payload", encode_raw_frame(FRAME_DATA, 10, b"12345")),
        ];

        for (label, wire) in bad_cases {
            let (client_raw, mut server_raw) = tokio::io::duplex(1024);
            let mut client = FramedWinPipeIo::new(client_raw);
            server_raw.write_all(&wire).await.unwrap();
            drop(server_raw);

            let mut out = Vec::new();
            let err = client
                .read_to_end(&mut out)
                .await
                .expect_err(&format!("case {label} must fail closed"));
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "case {label} must return InvalidData, got {err:?}"
            );

            // Latch stays Failed on subsequent reads.
            let mut extra = [0u8; 4];
            let err2 = client.read(&mut extra).await.unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
        }

        // Trailing framed bytes buffered behind WRITE_EOF in prefix fail closed immediately.
        let mut prefix_after_eof = encode_raw_frame(FRAME_WRITE_EOF, 0, b"");
        prefix_after_eof.extend_from_slice(&encode_raw_frame(FRAME_DATA, 2, b"hi"));
        let (client_raw, _server_raw) = tokio::io::duplex(256);
        let mut client = FramedWinPipeIo::with_buffered_prefix(client_raw, prefix_after_eof);
        let mut buf = [0u8; 8];
        let err = client.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn framed_win_pipe_io_handles_single_byte_trickle_reads() {
        let mut wire = Vec::new();
        write_data_frame(&mut wire, b"hello").await.unwrap();
        write_data_frame(&mut wire, b"-world").await.unwrap();
        write_eof_frame(&mut wire).await.unwrap();

        let (client_raw, mut server_raw) = tokio::io::duplex(64);
        let mut client = FramedWinPipeIo::new(client_raw);

        let writer = tokio::spawn(async move {
            for byte in wire {
                server_raw.write_all(&[byte]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });

        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello-world");
        writer.await.unwrap();
    }
}
