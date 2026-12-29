//! Strict 5-byte half-close framing for Windows named-pipe `stream_dial` stdio sessions
//! (`I-156`, v1.1).
//!
//! Why this exists:
//! - On Unix, `UnixStream` supports kernel half-close (`shutdown(SHUT_WR)`) and `is_write_closed()`.
//! - On Windows, Win32 Named Pipes have no half-close primitive (`NamedPipe::{poll_shutdown}` is
//!   a no-op `poll_flush`). Without explicit EOF framing, `echo hello | hogman dial echo` hangs
//!   forever waiting for remote FIN and remote-FIN deadlocks waiting for console `stdin`.
//! - Therefore, strictly on Windows named-pipe `stream_dial` Mode A (stdio), both sides of the
//!   local `hogman.exe` named pipe wrap payload chunks in a minimal 5-byte frame:
//!     - `0x01 || u32_be(len) || payload[len]` (`DATA`, strictly `1 <= len <= 65_536`)
//!     - `0x02 || 0u32_be` (`WRITE_EOF`, strictly `len == 0`)
//! - The decoder enforces a strict fail-closed state machine (`eof_seen: bool`) rejecting unknown
//!   tags, zero/oversized `DATA`, non-zero `WRITE_EOF`, any `DATA` after `WRITE_EOF`, duplicate
//!   `WRITE_EOF`, and truncated headers/payloads with `io::ErrorKind::InvalidData`, immediately
//!   dropping the pipe.
//!
//! Compiled unconditionally on ALL platforms (Linux, macOS, Windows) with `#![forbid(unsafe_code)]`
//! so cross-platform unit and property tests exercise every path everywhere.

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Frame kind byte for payload data (`1 <= len <= MAX_WIN_STDIO_FRAME_BYTES`).
pub const FRAME_DATA: u8 = 0x01;

/// Frame kind byte signaling write-side EOF (equivalent to `shutdown(SHUT_WR)`, `len == 0`).
pub const FRAME_WRITE_EOF: u8 = 0x02;

/// Fixed frame header size in bytes (`1-byte kind + 4-byte big-endian u32 length`).
pub const FRAME_HEADER_LEN: usize = 5;

/// Strict maximum payload size per `DATA` frame (`64 KiB`).
pub const MAX_WIN_STDIO_FRAME_BYTES: usize = 65_536;

/// Buffer chunk size used when reading from stdio or QUIC before framing (`32 KiB <= 64 KiB`).
const SPLICE_CHUNK_BYTES: usize = 32 * 1024;

/// QUIC application stream reset code matching `stream_forward::STREAM_ABORT_CODE`.
const STREAM_ABORT_CODE: u32 = 1;

/// Decoded frame on the Windows named-pipe stdio half-close stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinStdioFrame {
    /// Non-empty payload bytes (`1..=MAX_WIN_STDIO_FRAME_BYTES`).
    Data(Vec<u8>),
    /// Explicit write-side EOF (`len == 0`).
    WriteEof,
}

fn is_pipe_eof_err(err: &io::Error) -> bool {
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
    let hdr = [FRAME_DATA, len_be[0], len_be[1], len_be[2], len_be[3]];
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

/// Encodes and flushes a single `WRITE_EOF` frame (`0x02 || 0u32_be`).
pub async fn write_eof_frame<W: AsyncWrite + Unpin>(writer: &mut W) -> io::Result<()> {
    const EOF_FRAME: [u8; FRAME_HEADER_LEN] = [FRAME_WRITE_EOF, 0, 0, 0, 0];
    writer.write_all(&EOF_FRAME).await?;
    writer.flush().await
}

/// Strict fail-closed state-machine decoder for the 5-byte Windows stdio framing protocol.
///
/// Tracks `eof_seen` so any `DATA` frame, duplicate `WRITE_EOF`, unknown tag, or trailing bytes
/// after `WRITE_EOF` immediately fail closed with [`io::ErrorKind::InvalidData`].
#[derive(Debug, Default)]
pub struct WinStdioFrameDecoder {
    eof_seen: bool,
}

impl WinStdioFrameDecoder {
    /// Creates a fresh decoder expecting `DATA` frames followed by at most one `WRITE_EOF`.
    pub fn new() -> Self {
        Self { eof_seen: false }
    }

    /// Returns `true` once a valid `WRITE_EOF` frame has been decoded.
    #[cfg(test)]
    pub const fn eof_seen(&self) -> bool {
        self.eof_seen
    }

    /// Reads and strictly validates the next frame from `reader`.
    ///
    /// - Returns `Ok(None)` ONLY on clean transport EOF (`0` bytes read before header byte 0, or
    ///   `BrokenPipe`/`ConnectionReset` at header byte 0).
    /// - Returns `Err(io::ErrorKind::InvalidData)` on any protocol violation:
    ///   1. Unknown frame kind (`!= 0x01 && != 0x02`).
    ///   2. `DATA` with `len == 0` or `len > 65_536`.
    ///   3. `WRITE_EOF` with `len != 0`.
    ///   4. Any `DATA` frame after `WRITE_EOF`.
    ///   5. A second `WRITE_EOF` frame after `WRITE_EOF`.
    ///   6. Truncated 1..4-byte header or truncated `DATA` payload.
    pub async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> io::Result<Option<WinStdioFrame>> {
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
                        format!("protocol violation: WRITE_EOF frame must have length 0 (got {len})"),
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

struct ResetSendOnAbort {
    send: SendStream,
    abort_flag: Arc<AtomicBool>,
}

impl Drop for ResetSendOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

struct StopRecvOnAbort {
    recv: RecvStream,
    abort_flag: Arc<AtomicBool>,
}

impl Drop for StopRecvOnAbort {
    fn drop(&mut self) {
        if self.abort_flag.load(Ordering::Acquire) {
            let _ = self.recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
        }
    }
}

/// Daemon-side framed bidirectional splice between a bound `ALPN_STREAM` QUIC bi-stream
/// `(send, recv)` and a Windows named-pipe IPC stream `(pipe_read, pipe_write)`.
///
/// Guarantees:
/// - QUIC `recv` chunks are framed as `DATA`; QUIC FIN (`Ok(None)`) writes `WRITE_EOF` and flushes.
/// - Client `WRITE_EOF` calls `send.finish()` cleanly without interrupting `quic_to_pipe`, while
///   continuing to watch for abrupt client disconnect or forbidden post-EOF frames until
///   `quic_to_pipe` finishes.
/// - Any malformed frame (`InvalidData`) cancels the splice immediately, resets/stops QUIC, and
///   drops both pipe halves immediately.
#[cfg_attr(not(windows), allow(dead_code))]
pub async fn splice_quic_and_framed_pipe<PR, PW>(
    send: SendStream,
    recv: RecvStream,
    mut pipe_read: PR,
    mut pipe_write: PW,
    cancel: CancellationToken,
) where
    PR: AsyncRead + Unpin + Send,
    PW: AsyncWrite + Unpin + Send,
{
    let abort_flag = Arc::new(AtomicBool::new(false));
    let io_err_cancel = CancellationToken::new();
    let quic_to_pipe_done = CancellationToken::new();

    let mut send_guard = ResetSendOnAbort {
        send,
        abort_flag: Arc::clone(&abort_flag),
    };
    let mut recv_guard = StopRecvOnAbort {
        recv,
        abort_flag: Arc::clone(&abort_flag),
    };

    let io_err_a = io_err_cancel.clone();
    let quic_done_tx = quic_to_pipe_done.clone();
    let quic_to_pipe = async move {
        let mut buf = vec![0u8; SPLICE_CHUNK_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_a.cancelled() => {
                    quic_done_tx.cancel();
                    return;
                }
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    let _ = write_eof_frame(&mut pipe_write).await;
                    quic_done_tx.cancel();
                    return;
                }
                Ok(Some(n)) => {
                    if write_data_frame(&mut pipe_write, &buf[..n]).await.is_err() {
                        io_err_a.cancel();
                        quic_done_tx.cancel();
                        return;
                    }
                }
                Err(_) => {
                    io_err_a.cancel();
                    quic_done_tx.cancel();
                    return;
                }
            }
        }
    };

    let io_err_b = io_err_cancel.clone();
    let quic_done_rx = quic_to_pipe_done.clone();
    let pipe_to_quic = async move {
        let mut decoder = WinStdioFrameDecoder::new();
        let stopped = send_guard.send.stopped();
        tokio::pin!(stopped);
        let mut send_closed = false;

        loop {
            let frame_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                _ = quic_done_rx.cancelled(), if send_closed => return,
                stop_res = &mut stopped, if !send_closed => {
                    match stop_res {
                        Ok(_) => {
                            // Peer sent STOP_SENDING: stop forwarding client->QUIC without
                            // cancelling quic_to_pipe so any pending remote response drains!
                            send_closed = true;
                            continue;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                res = decoder.read_next(&mut pipe_read) => res,
            };

            match frame_res {
                Ok(Some(WinStdioFrame::Data(payload))) => {
                    if send_closed {
                        // Peer already sent STOP_SENDING; discard remaining client payload cleanly.
                        continue;
                    }
                    match send_guard.send.write_all(&payload).await {
                        Ok(()) => {}
                        Err(iroh::endpoint::WriteError::Stopped(_)) => {
                            send_closed = true;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                Ok(Some(WinStdioFrame::WriteEof)) => {
                    if !send_closed {
                        let _ = send_guard.send.finish();
                        send_closed = true;
                    }
                    // Keep selecting on `quic_done_rx` and `decoder.read_next`:
                    // - Normal half-close: `quic_done_rx` fires once remote finishes stdout.
                    // - Client abrupt close: `Ok(None)` cancels `io_err_b`.
                    // - Malicious post-EOF frame: `Err(InvalidData)` cancels `io_err_b`!
                }
                Ok(None) => {
                    if !send_closed {
                        let _ = send_guard.send.finish();
                    }
                    if !quic_done_rx.is_cancelled() {
                        // Client dropped pipe before remote finished writing.
                        io_err_b.cancel();
                    }
                    return;
                }
                Err(_) => {
                    // Fail closed immediately on malformed frame or transport error.
                    io_err_b.cancel();
                    return;
                }
            }
        }
    };

    {
        let copy_both = async move {
            tokio::join!(quic_to_pipe, pipe_to_quic);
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

/// Client-side framed stdio splice over a Windows named-pipe IPC stream after reading
/// `{"ok":true,...}\n`.
///
/// Guarantees:
/// - Prepends `buffered_prefix` (any framed bytes already buffered behind `{"ok":true}\n`) BEFORE
///   decoding frames so immediate remote banners are NEVER lost.
/// - On `stdin` EOF, writes `WRITE_EOF` (`0x02 || 0u32_be`), flushes, and keeps the pipe alive
///   so remaining remote `DATA` frames drain cleanly to `stdout` without hanging.
/// - On remote `WRITE_EOF`, flushes `stdout` while keeping `stdin_to_pipe` alive for upload-only
///   sinks; once the daemon closes the pipe (`Ok(None)`), cancels `peer_fully_closed` so idle
///   console `stdin` exits cleanly without hanging.
/// - On ANY malformed frame (`InvalidData`), immediately cancels both directions, drops the pipe
///   handles, and returns the error fail-closed.
#[cfg_attr(not(windows), allow(dead_code))]
pub async fn splice_framed_pipe_and_stdio<PR, PW, R, W>(
    pipe_read: PR,
    mut pipe_write: PW,
    buffered_prefix: Vec<u8>,
    mut stdin: R,
    mut stdout: W,
    cancel: CancellationToken,
) -> anyhow::Result<()>
where
    PR: AsyncRead + Unpin + Send,
    PW: AsyncWrite + Unpin + Send,
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut chained_read = io::Cursor::new(buffered_prefix).chain(pipe_read);
    let peer_fully_closed = CancellationToken::new();
    let fatal_cancel = CancellationToken::new();

    let peer_closed_for_stdin = peer_fully_closed.clone();
    let fatal_for_stdin = fatal_cancel.clone();
    let fatal_for_stdout = fatal_cancel.clone();
    let cancel_for_stdin = cancel.clone();
    let cancel_for_stdout = cancel.clone();

    let pipe_to_stdout = async move {
        let mut decoder = WinStdioFrameDecoder::new();
        loop {
            let next = tokio::select! {
                biased;
                _ = cancel_for_stdout.cancelled() => return Ok::<(), io::Error>(()),
                _ = fatal_for_stdout.cancelled() => return Ok(()),
                res = decoder.read_next(&mut chained_read) => res,
            };
            match next {
                Ok(Some(WinStdioFrame::Data(payload))) => {
                    if let Err(err) = stdout.write_all(&payload).await {
                        fatal_for_stdout.cancel();
                        return Err(err);
                    }
                    if let Err(err) = stdout.flush().await {
                        fatal_for_stdout.cancel();
                        return Err(err);
                    }
                }
                Ok(Some(WinStdioFrame::WriteEof)) => {
                    if let Err(err) = stdout.flush().await {
                        fatal_for_stdout.cancel();
                        return Err(err);
                    }
                    // Keep reading until pipe closes (`Ok(None)`) so:
                    // 1. Upload-only sinks can keep reading `stdin` after remote half-close.
                    // 2. Any illegal frame after `WRITE_EOF` is caught fail-closed immediately.
                }
                Ok(None) => {
                    let _ = stdout.flush().await;
                    peer_fully_closed.cancel();
                    return Ok(());
                }
                Err(err) => {
                    fatal_for_stdout.cancel();
                    peer_fully_closed.cancel();
                    return Err(err);
                }
            }
        }
    };

    // Return `PW` on clean `stdin` EOF so `pipe_write` stays alive until `pipe_to_stdout`
    // finishes draining remote stdout bytes (preventing premature EOF on duplex pipes).
    let stdin_to_pipe = async move {
        let mut buf = vec![0u8; SPLICE_CHUNK_BYTES];
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_for_stdin.cancelled() => return Ok::<PW, io::Error>(pipe_write),
                _ = fatal_for_stdin.cancelled() => return Ok(pipe_write),
                _ = peer_closed_for_stdin.cancelled() => return Ok(pipe_write),
                res = stdin.read(&mut buf) => res?,
            };
            if n == 0 {
                if let Err(err) = write_eof_frame(&mut pipe_write).await
                    && !is_pipe_eof_err(&err)
                {
                    fatal_for_stdin.cancel();
                    return Err(err);
                }
                return Ok(pipe_write);
            }
            if let Err(err) = write_data_frame(&mut pipe_write, &buf[..n]).await {
                if is_pipe_eof_err(&err) {
                    return Ok(pipe_write);
                }
                fatal_for_stdin.cancel();
                return Err(err);
            }
        }
    };

    let (out_res, in_res) = tokio::join!(pipe_to_stdout, stdin_to_pipe);
    // Drop `pipe_write` (if returned) immediately upon join completion.
    let _held_write = in_res?;
    out_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_raw_frame(tag: u8, len: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
        out.push(tag);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn win_stdio_frame_roundtrip_data_boundaries_and_eof() {
        let mut wire = Vec::new();
        write_data_frame(&mut wire, b"a").await.unwrap();
        let max_payload = vec![0x5Au8; MAX_WIN_STDIO_FRAME_BYTES];
        write_data_frame(&mut wire, &max_payload).await.unwrap();
        write_eof_frame(&mut wire).await.unwrap();

        let mut cursor = io::Cursor::new(wire);
        let mut dec = WinStdioFrameDecoder::new();
        assert!(!dec.eof_seen());
        assert_eq!(
            dec.read_next(&mut cursor).await.unwrap(),
            Some(WinStdioFrame::Data(b"a".to_vec()))
        );
        assert_eq!(
            dec.read_next(&mut cursor).await.unwrap(),
            Some(WinStdioFrame::Data(max_payload))
        );
        assert_eq!(
            dec.read_next(&mut cursor).await.unwrap(),
            Some(WinStdioFrame::WriteEof)
        );
        assert!(dec.eof_seen());
        assert_eq!(dec.read_next(&mut cursor).await.unwrap(), None);
    }

    #[tokio::test]
    async fn win_stdio_frame_encoder_rejects_empty_and_oversized_payloads() {
        let mut wire = Vec::new();
        let err_empty = write_data_frame(&mut wire, b"").await.unwrap_err();
        assert_eq!(err_empty.kind(), io::ErrorKind::InvalidInput);
        let oversized = vec![0u8; MAX_WIN_STDIO_FRAME_BYTES + 1];
        let err_big = write_data_frame(&mut wire, &oversized).await.unwrap_err();
        assert_eq!(err_big.kind(), io::ErrorKind::InvalidInput);
        assert!(wire.is_empty());
    }

    #[tokio::test]
    async fn win_stdio_frame_decoder_fails_closed_on_every_protocol_violation() {
        // 1. Unknown frame tags (0x00, 0x03..=0xFF samples)
        for bad_tag in [0x00u8, 0x03, 0x04, 0x7F, 0x80, 0xFE, 0xFF] {
            let wire = encode_raw_frame(bad_tag, 0, b"");
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidData,
                "unknown tag 0x{bad_tag:02x} must fail with InvalidData"
            );
        }

        // 2. DATA with len == 0
        {
            let wire = encode_raw_frame(FRAME_DATA, 0, b"");
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 3. DATA with len > 65_536
        for bad_len in [
            (MAX_WIN_STDIO_FRAME_BYTES as u32) + 1,
            1_000_000,
            u32::MAX,
        ] {
            let wire = encode_raw_frame(FRAME_DATA, bad_len, b"abcd");
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 4. WRITE_EOF with len != 0
        for bad_len in [1u32, 4, 65_536, u32::MAX] {
            let wire = encode_raw_frame(FRAME_WRITE_EOF, bad_len, b"x");
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 5. DATA after WRITE_EOF
        {
            let mut wire = encode_raw_frame(FRAME_WRITE_EOF, 0, b"");
            wire.extend_from_slice(&encode_raw_frame(FRAME_DATA, 3, b"abc"));
            let mut cursor = io::Cursor::new(wire);
            let mut dec = WinStdioFrameDecoder::new();
            assert_eq!(
                dec.read_next(&mut cursor).await.unwrap(),
                Some(WinStdioFrame::WriteEof)
            );
            let err = dec.read_next(&mut cursor).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 6. Second (duplicate) WRITE_EOF
        {
            let mut wire = encode_raw_frame(FRAME_WRITE_EOF, 0, b"");
            wire.extend_from_slice(&encode_raw_frame(FRAME_WRITE_EOF, 0, b""));
            let mut cursor = io::Cursor::new(wire);
            let mut dec = WinStdioFrameDecoder::new();
            assert_eq!(
                dec.read_next(&mut cursor).await.unwrap(),
                Some(WinStdioFrame::WriteEof)
            );
            let err = dec.read_next(&mut cursor).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 7. Unknown tag after WRITE_EOF
        {
            let mut wire = encode_raw_frame(FRAME_WRITE_EOF, 0, b"");
            wire.extend_from_slice(&encode_raw_frame(0x99, 0, b""));
            let mut cursor = io::Cursor::new(wire);
            let mut dec = WinStdioFrameDecoder::new();
            assert_eq!(
                dec.read_next(&mut cursor).await.unwrap(),
                Some(WinStdioFrame::WriteEof)
            );
            let err = dec.read_next(&mut cursor).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 8. Truncated headers (1..=4 bytes)
        for trunc in 1..FRAME_HEADER_LEN {
            let wire = vec![FRAME_DATA; trunc];
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 9. Truncated DATA payload (header promises 10 bytes, stream ends after 9)
        {
            let wire = encode_raw_frame(FRAME_DATA, 10, b"123456789");
            let mut dec = WinStdioFrameDecoder::new();
            let err = dec.read_next(&mut io::Cursor::new(wire)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // 10. Truncated trailing bytes after WRITE_EOF
        {
            let mut wire = encode_raw_frame(FRAME_WRITE_EOF, 0, b"");
            wire.extend_from_slice(&[FRAME_DATA, 0]);
            let mut cursor = io::Cursor::new(wire);
            let mut dec = WinStdioFrameDecoder::new();
            assert_eq!(
                dec.read_next(&mut cursor).await.unwrap(),
                Some(WinStdioFrame::WriteEof)
            );
            let err = dec.read_next(&mut cursor).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn win_stdio_frame_decoder_randomized_property_fuzz_never_panics_and_enforces_invariants()
    {
        // Deterministic xorshift64* PRNG for reproducible cross-platform fuzzing.
        let mut seed: u64 = 0x5EED_CAFE_1560_BEEF;
        let mut next_u64 = || -> u64 {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            seed.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        // A. Valid random frame sequences always round-trip verbatim.
        for _ in 0..64 {
            let num_frames = (next_u64() % 12) as usize;
            let mut expected = Vec::new();
            let mut wire = Vec::new();
            for _ in 0..num_frames {
                let len = ((next_u64() % 4096) as usize).max(1);
                let mut payload = vec![0u8; len];
                for b in &mut payload {
                    *b = (next_u64() & 0xFF) as u8;
                }
                write_data_frame(&mut wire, &payload).await.unwrap();
                expected.push(WinStdioFrame::Data(payload));
            }
            if next_u64() & 1 == 0 {
                write_eof_frame(&mut wire).await.unwrap();
                expected.push(WinStdioFrame::WriteEof);
            }

            let mut cursor = io::Cursor::new(wire);
            let mut dec = WinStdioFrameDecoder::new();
            let mut got = Vec::new();
            while let Some(frame) = dec.read_next(&mut cursor).await.unwrap() {
                got.push(frame);
            }
            assert_eq!(got, expected);
        }

        // B. Arbitrary random byte buffers never panic and always satisfy strict decoder invariants.
        for _ in 0..256 {
            let len = (next_u64() % 512) as usize;
            let mut raw = vec![0u8; len];
            for b in &mut raw {
                *b = (next_u64() & 0xFF) as u8;
            }
            let mut cursor = io::Cursor::new(raw);
            let mut dec = WinStdioFrameDecoder::new();
            let mut saw_eof = false;
            loop {
                match dec.read_next(&mut cursor).await {
                    Ok(Some(WinStdioFrame::Data(d))) => {
                        assert!(!saw_eof, "decoder must never emit DATA after WRITE_EOF");
                        assert!(!d.is_empty() && d.len() <= MAX_WIN_STDIO_FRAME_BYTES);
                    }
                    Ok(Some(WinStdioFrame::WriteEof)) => {
                        assert!(!saw_eof, "decoder must never emit duplicate WRITE_EOF");
                        saw_eof = true;
                    }
                    Ok(None) => break,
                    Err(err) => {
                        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
                        break;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn win_stdio_bidirectional_half_close_drains_remaining_stdout_without_hanging() {
        // Simulates `echo "hello-half-close" | hogman dial echo`:
        // Client hits stdin EOF immediately -> sends WRITE_EOF -> server waits for WRITE_EOF
        // before echoing back buffered banner + reply + WRITE_EOF and closing pipe.
        let (client_pipe, server_pipe) = tokio::io::duplex(4096);
        let (client_pipe_r, client_pipe_w) = tokio::io::split(client_pipe);
        let (mut server_pipe_r, mut server_pipe_w) = tokio::io::split(server_pipe);

        // Pre-seed a buffered prefix banner (simulating bytes read alongside `{"ok":true}\n`).
        let mut buffered_prefix = Vec::new();
        write_data_frame(&mut buffered_prefix, b"BANNER:")
            .await
            .unwrap();

        let server_task = tokio::spawn(async move {
            let mut dec = WinStdioFrameDecoder::new();
            let mut collected = Vec::new();
            loop {
                match dec.read_next(&mut server_pipe_r).await.unwrap() {
                    Some(WinStdioFrame::Data(chunk)) => collected.extend_from_slice(&chunk),
                    Some(WinStdioFrame::WriteEof) => break,
                    None => panic!("expected WRITE_EOF before pipe close"),
                }
            }
            assert_eq!(collected, b"hello-half-close\n");
            // Only AFTER client's stdin EOF (WRITE_EOF) does server echo the response!
            write_data_frame(&mut server_pipe_w, b"ECHO:")
                .await
                .unwrap();
            write_data_frame(&mut server_pipe_w, &collected)
                .await
                .unwrap();
            write_eof_frame(&mut server_pipe_w).await.unwrap();
            // Drop server pipe to signal full close after flushing.
            drop(server_pipe_w);
            drop(server_pipe_r);
        });

        let stdin = io::Cursor::new(b"hello-half-close\n".to_vec());
        let mut stdout = Vec::new();
        let cancel = CancellationToken::new();

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            splice_framed_pipe_and_stdio(
                client_pipe_r,
                client_pipe_w,
                buffered_prefix,
                stdin,
                &mut stdout,
                cancel,
            ),
        )
        .await
        .expect("half-close splice must complete without hanging")
        .expect("half-close splice must succeed");

        server_task.await.unwrap();
        assert_eq!(stdout, b"BANNER:ECHO:hello-half-close\n");
    }

    #[tokio::test]
    async fn win_stdio_splice_exits_cleanly_on_idle_stdin_when_remote_closes_and_fails_on_bad_frame()
    {
        // 1. Remote sends banner + WRITE_EOF and closes pipe while client stdin stays open forever.
        let (client_pipe, server_pipe) = tokio::io::duplex(1024);
        let (client_pipe_r, client_pipe_w) = tokio::io::split(client_pipe);
        let (_server_pipe_r, mut server_pipe_w) = tokio::io::split(server_pipe);
        let (_stdin_tx, idle_stdin_rx) = tokio::io::duplex(64);
        let mut stdout = Vec::new();

        let srv = tokio::spawn(async move {
            write_data_frame(&mut server_pipe_w, b"bye").await.unwrap();
            write_eof_frame(&mut server_pipe_w).await.unwrap();
            drop(server_pipe_w);
            drop(_server_pipe_r);
        });

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            splice_framed_pipe_and_stdio(
                client_pipe_r,
                client_pipe_w,
                Vec::new(),
                idle_stdin_rx,
                &mut stdout,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("idle stdin must not hang when peer closes pipe")
        .expect("clean close succeeds");
        srv.await.unwrap();
        assert_eq!(stdout, b"bye");

        // 2. Malformed frame (DATA after WRITE_EOF) fails closed immediately with InvalidData!
        let (client_pipe2, server_pipe2) = tokio::io::duplex(1024);
        let (client_pipe_r2, client_pipe_w2) = tokio::io::split(client_pipe2);
        let (_server_pipe_r2, mut server_pipe_w2) = tokio::io::split(server_pipe2);
        let (_stdin_tx2, idle_stdin_rx2) = tokio::io::duplex(64);
        let mut stdout2 = Vec::new();

        let bad_srv = tokio::spawn(async move {
            write_eof_frame(&mut server_pipe_w2).await.unwrap();
            write_data_frame(&mut server_pipe_w2, b"illegal")
                .await
                .unwrap();
        });

        let err = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            splice_framed_pipe_and_stdio(
                client_pipe_r2,
                client_pipe_w2,
                Vec::new(),
                idle_stdin_rx2,
                &mut stdout2,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("bad frame must abort promptly")
        .expect_err("DATA after WRITE_EOF must fail closed");
        let io_err = err
            .downcast_ref::<io::Error>()
            .expect("expected io::Error");
        assert_eq!(io_err.kind(), io::ErrorKind::InvalidData);
        let _ = bad_srv.await;
    }
}
