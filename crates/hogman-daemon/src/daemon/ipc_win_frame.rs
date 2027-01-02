//! QUIC and stdio splice helpers built on top of [`hogman_client_core::win_pipe_frame`]
//! (`I-156`, Wave 4B-1).
//!
//! Core 5-byte `win_stdio_v1` framing (`DATA (0x01)` / `WRITE_EOF (0x02)`),
//! [`WinStdioFrameDecoder`], and [`hogman_desktop_platform::win_pipe_frame::FramedWinPipeIo`] live in
//! `hogman-client-core::win_pipe_frame` so `hogman-daemon`, `hogman-cli`, and leaf crates share
//! one single audited implementation.

#![forbid(unsafe_code)]

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
pub use hogman_desktop_platform::win_pipe_frame::{
    FRAME_DATA, FRAME_HEADER_LEN, FRAME_WRITE_EOF, MAX_WIN_STDIO_FRAME_BYTES,
};
pub use hogman_desktop_platform::win_pipe_frame::{
    WinStdioFrame, WinStdioFrameDecoder, is_pipe_eof_err, write_data_frame, write_eof_frame,
};

/// Buffer chunk size used when reading from stdio or QUIC before framing (`32 KiB <= 64 KiB`).
const SPLICE_CHUNK_BYTES: usize = 32 * 1024;

/// QUIC application stream reset code matching `stream_forward::STREAM_ABORT_CODE`.
const STREAM_ABORT_CODE: u32 = 1;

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
/// - Returns `true` (`completed_cleanly`) iff `quic_to_pipe` reached clean `Ok(None)` EOF and
///   wrote/flushed `WRITE_EOF`, `pipe_to_quic` finished without fatal error, and `cancel` did not
///   fire.
#[cfg_attr(not(windows), allow(dead_code))]
pub async fn splice_quic_and_framed_pipe<PR, PW>(
    send: SendStream,
    recv: RecvStream,
    mut pipe_read: PR,
    mut pipe_write: PW,
    cancel: CancellationToken,
) -> bool
where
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
                    return false;
                }
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    let eof_ok = write_eof_frame(&mut pipe_write).await.is_ok();
                    if !eof_ok {
                        io_err_a.cancel();
                    }
                    quic_done_tx.cancel();
                    return eof_ok;
                }
                Ok(Some(n)) => {
                    if write_data_frame(&mut pipe_write, &buf[..n]).await.is_err() {
                        io_err_a.cancel();
                        quic_done_tx.cancel();
                        return false;
                    }
                }
                Err(_) => {
                    io_err_a.cancel();
                    quic_done_tx.cancel();
                    return false;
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
        let mut send_finished = false;
        let mut send_drained = false;

        loop {
            let frame_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                _ = quic_done_rx.cancelled(), if send_drained => return,
                stop_res = &mut stopped, if !send_drained => {
                    match stop_res {
                        Ok(_) => {
                            // Peer sent STOP_SENDING OR acknowledged all FIN bytes cleanly:
                            // stop forwarding client->QUIC without cancelling quic_to_pipe so
                            // any pending remote response drains!
                            send_finished = true;
                            send_drained = true;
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
                    if send_finished {
                        // Peer already sent STOP_SENDING; discard remaining client payload cleanly.
                        continue;
                    }
                    match send_guard.send.write_all(&payload).await {
                        Ok(()) => {}
                        Err(iroh::endpoint::WriteError::Stopped(_)) => {
                            send_finished = true;
                            send_drained = true;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                Ok(Some(WinStdioFrame::WriteEof)) => {
                    if !send_finished {
                        send_finished = true;
                        if send_guard.send.finish().is_err() {
                            send_drained = true;
                        }
                    }
                    // Keep selecting on `stopped` (until peer ACKs FIN), `quic_done_rx`, and
                    // `decoder.read_next`:
                    // - Normal half-close: `stopped` resolves once peer ACKs FIN and `quic_done_rx`
                    //   fires once remote finishes stdout.
                    // - Client abrupt close: `Ok(None)` handles shutdown cleanly.
                    // - Malicious post-EOF frame: `Err(InvalidData)` cancels `io_err_b`!
                }
                Ok(None) => {
                    let had_explicit_eof = send_finished;
                    if !had_explicit_eof && send_guard.send.finish().is_err() {
                        send_drained = true;
                    }
                    if !had_explicit_eof && !quic_done_rx.is_cancelled() {
                        // Client abruptly dropped pipe without sending WRITE_EOF before remote
                        // finished writing.
                        io_err_b.cancel();
                        return;
                    }
                    if !send_drained {
                        let stop_res = tokio::select! {
                            biased;
                            _ = io_err_b.cancelled() => Ok(None),
                            res = &mut stopped => res,
                        };
                        if stop_res.is_err() {
                            io_err_b.cancel();
                        }
                    }
                    // When `had_explicit_eof` is true, return cleanly without cancelling
                    // `quic_to_pipe` (matching Unix `local_to_quic` half-close semantics): our
                    // finished SendStream is already ACKed, and any further remote bytes will
                    // fail cleanly on `pipe_write` while a remote FIN closes cleanly.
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
        let copy_both = async move { tokio::join!(quic_to_pipe, pipe_to_quic) };
        tokio::pin!(copy_both);

        let completed_cleanly = tokio::select! {
            biased;
            _ = cancel.cancelled() => false,
            (quic_eof, ()) = &mut copy_both => {
                quic_eof && !io_err_cancel.is_cancelled() && !cancel.is_cancelled()
            }
        };

        if !completed_cleanly {
            abort_flag.store(true, Ordering::Release);
        }
        completed_cleanly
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
        let mut stdout_shut_down = false;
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
                    if !stdout_shut_down {
                        stdout_shut_down = true;
                        let _ = stdout.shutdown().await;
                    }
                    // Keep reading until pipe closes (`Ok(None)`) so:
                    // 1. Upload-only sinks can keep reading `stdin` after remote half-close.
                    // 2. Any illegal frame after `WRITE_EOF` is caught fail-closed immediately.
                }
                Ok(None) => {
                    let _ = stdout.flush().await;
                    if !stdout_shut_down {
                        let _ = stdout.shutdown().await;
                    }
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

    #[tokio::test]
    async fn win_framed_pipe_quic_slow_reader_graceful_drain_preserves_full_12mib_payload() {
        use hogman_desktop_platform::win_pipe_frame::FramedWinPipeIo;
        use hogman_dag::ALPN_STREAM;
        use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::stream::{
            StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind,
            graceful_ephemeral_drain_and_close, spawn_stream_path_window_adjuster,
        };
        use std::net::{Ipv4Addr, SocketAddr};
        use std::time::Duration;

        const PAYLOAD_BYTES: usize = 12 * 1024 * 1024;
        let payload: Vec<u8> = (0..PAYLOAD_BYTES)
            .map(|i| ((i.wrapping_mul(37)) ^ (i >> 8)) as u8)
            .collect();
        let expected_hash = blake3::hash(&payload);

        hogman_net::ensure_crypto_provider();
        let pen_id = [0x77u8; 32];
        let mk_ep = |key_byte: u8, alpns: Vec<Vec<u8>>| async move {
            let mut cfg = PenEndpointConfig::new(pen_id, [key_byte; 32], Vec::new());
            cfg.allow_relay_disabled = true;
            cfg.https_probes = false;
            cfg.alpns = alpns;
            cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
            ManagedPenEndpoint::bind(cfg).await.expect("bind loopback")
        };

        let srv_ep = mk_ep(0x81, vec![ALPN_STREAM.to_vec()]).await;
        let cli_ep = mk_ep(0x82, Vec::new()).await;
        let srv_addr = srv_ep.local_addr().to_iroh_addr().unwrap();

        let srv_ep_bg = Arc::clone(&srv_ep);
        let send_payload = payload.clone();
        let srv_task = tokio::spawn(async move {
            let inc = srv_ep_bg.endpoint().accept().await.unwrap();
            let conn = inc.await.unwrap();
            let adj = spawn_stream_path_window_adjuster(conn.clone());
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let _ = StreamBindPreamble::read_from(&mut recv).await.unwrap();
            StreamBindAck::ok().write_to(&mut send).await.unwrap();

            let (client_pipe, daemon_pipe) = tokio::io::duplex(256 * 1024);
            let (dp_read, dp_write) = tokio::io::split(daemon_pipe);
            let mut client_io = FramedWinPipeIo::new(client_pipe);

            let writer_task = tokio::spawn(async move {
                client_io.write_all(&send_payload).await.unwrap();
                client_io.flush().await.unwrap();
                client_io.shutdown().await.unwrap();
                let mut eof = Vec::new();
                client_io.read_to_end(&mut eof).await.unwrap();
                assert!(eof.is_empty());
            });

            let cancel = CancellationToken::new();
            let clean = splice_quic_and_framed_pipe(send, recv, dp_read, dp_write, cancel.clone()).await;
            assert!(clean, "sender framed-pipe splice must complete cleanly");
            graceful_ephemeral_drain_and_close(&conn, clean, &cancel).await;
            writer_task.await.unwrap();
            adj.abort();
        });

        let (cli_conn, _guard) =
            connect_stream_direct(cli_ep.endpoint(), srv_addr, Duration::from_secs(5))
                .await
                .unwrap();
        let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("win-drain").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());

        let (client_pipe, daemon_pipe) = tokio::io::duplex(256 * 1024);
        let (dp_read, dp_write) = tokio::io::split(daemon_pipe);
        let mut client_io = FramedWinPipeIo::new(client_pipe);

        let cli_conn_bg = cli_conn.clone();
        let daemon_splice_task = tokio::spawn(async move {
            let cancel = CancellationToken::new();
            let clean =
                splice_quic_and_framed_pipe(send, recv, dp_read, dp_write, cancel.clone()).await;
            assert!(clean, "receiver framed-pipe splice must complete cleanly");
            graceful_ephemeral_drain_and_close(&cli_conn_bg, clean, &cancel).await;
        });

        // Slow receiver immediately sends WRITE_EOF (`stdin = DEVNULL`) and sleeps 2 ms per 64 KiB!
        client_io.shutdown().await.unwrap();
        let mut hasher = blake3::Hasher::new();
        let mut total = 0usize;
        let mut buf = vec![0u8; 64 * 1024];
        let mut last_byte_at = tokio::time::Instant::now();
        loop {
            let n = client_io.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            total += n;
            last_byte_at = tokio::time::Instant::now();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::timeout(Duration::from_secs(5), daemon_splice_task)
            .await
            .expect("receiver daemon drain must exit promptly")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), srv_task)
            .await
            .expect("sender daemon drain must exit promptly")
            .unwrap();

        assert_eq!(total, PAYLOAD_BYTES);
        assert_eq!(hasher.finalize(), expected_hash);
        assert!(
            last_byte_at.elapsed() < Duration::from_millis(500),
            "framed-pipe graceful drain teardown stalled: {:?}",
            last_byte_at.elapsed()
        );

        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
    }

    #[tokio::test]
    async fn run038_win_framed_stdio_shuts_down_stdout_on_write_eof_and_preserves_upload_sink() {
        use std::time::Duration;

        // Part A: OpenSSH-style duplex peer where remote sends DATA + WRITE_EOF while keeping the
        // pipe open (TCP `sshd` scenario without `STOP_SENDING`). `splice_framed_pipe_and_stdio`
        // must call `stdout.shutdown()` immediately on `WRITE_EOF` so the peer sees EOF, closes
        // `stdin`, and everything unwinds in < 500 ms.
        {
            let (client_pipe, server_pipe) = tokio::io::duplex(4096);
            let (client_pipe_r, client_pipe_w) = tokio::io::split(client_pipe);
            let (mut server_pipe_r, mut server_pipe_w) = tokio::io::split(server_pipe);

            let (mut peer_out_r, cli_stdout_w) = tokio::io::duplex(4096);
            let (cli_stdin_w, cli_stdin_r) = tokio::io::duplex(4096);

            let srv_task = tokio::spawn(async move {
                write_data_frame(&mut server_pipe_w, b"SSH-2.0-sshd\r\n")
                    .await
                    .unwrap();
                write_eof_frame(&mut server_pipe_w).await.unwrap();
                // Keep pipe open until client sends WRITE_EOF!
                let mut dec = WinStdioFrameDecoder::new();
                assert_eq!(
                    dec.read_next(&mut server_pipe_r).await.unwrap(),
                    Some(WinStdioFrame::WriteEof)
                );
                drop(server_pipe_w);
                drop(server_pipe_r);
            });

            let splice_task = tokio::spawn(splice_framed_pipe_and_stdio(
                client_pipe_r,
                client_pipe_w,
                Vec::new(),
                cli_stdin_r,
                cli_stdout_w,
                CancellationToken::new(),
            ));

            let mut got = Vec::new();
            tokio::time::timeout(Duration::from_millis(500), peer_out_r.read_to_end(&mut got))
                .await
                .expect("stdout must receive EOF via shutdown() immediately on WRITE_EOF")
                .unwrap();
            assert_eq!(got, b"SSH-2.0-sshd\r\n");

            // Peer closes stdin upon seeing stdout EOF.
            drop(cli_stdin_w);

            tokio::time::timeout(Duration::from_millis(500), srv_task)
                .await
                .expect("server must observe client WRITE_EOF within 500 ms")
                .unwrap();
            tokio::time::timeout(Duration::from_millis(500), splice_task)
                .await
                .expect("framed stdio splice must unwind within 500 ms")
                .unwrap()
                .unwrap();
        }

        // Part B: Upload-only half-close sink preserved after `WRITE_EOF` + `stdout.shutdown()`.
        {
            let (client_pipe, server_pipe) = tokio::io::duplex(4096);
            let (client_pipe_r, client_pipe_w) = tokio::io::split(client_pipe);
            let (mut server_pipe_r, mut server_pipe_w) = tokio::io::split(server_pipe);

            let (mut peer_out_r, cli_stdout_w) = tokio::io::duplex(4096);
            let (mut cli_stdin_w, cli_stdin_r) = tokio::io::duplex(4096);

            let srv_task = tokio::spawn(async move {
                write_data_frame(&mut server_pipe_w, b"SINK\n")
                    .await
                    .unwrap();
                write_eof_frame(&mut server_pipe_w).await.unwrap();
                let mut dec = WinStdioFrameDecoder::new();
                let mut uploaded = Vec::new();
                loop {
                    match dec.read_next(&mut server_pipe_r).await.unwrap() {
                        Some(WinStdioFrame::Data(chunk)) => uploaded.extend_from_slice(&chunk),
                        Some(WinStdioFrame::WriteEof) => break,
                        None => panic!("expected WRITE_EOF after upload"),
                    }
                }
                drop(server_pipe_w);
                drop(server_pipe_r);
                uploaded
            });

            let splice_task = tokio::spawn(splice_framed_pipe_and_stdio(
                client_pipe_r,
                client_pipe_w,
                Vec::new(),
                cli_stdin_r,
                cli_stdout_w,
                CancellationToken::new(),
            ));

            let mut header = Vec::new();
            tokio::time::timeout(
                Duration::from_millis(500),
                peer_out_r.read_to_end(&mut header),
            )
            .await
            .expect("header + stdout EOF")
            .unwrap();
            assert_eq!(header, b"SINK\n");

            tokio::time::sleep(Duration::from_millis(50)).await;
            cli_stdin_w
                .write_all(b"upload-after-write-eof")
                .await
                .unwrap();
            drop(cli_stdin_w);

            let uploaded = tokio::time::timeout(Duration::from_secs(1), srv_task)
                .await
                .expect("server upload read")
                .unwrap();
            assert_eq!(uploaded, b"upload-after-write-eof");
            tokio::time::timeout(Duration::from_secs(1), splice_task)
                .await
                .expect("upload sink splice completes")
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn run038_win_framed_pipe_quic_stop_sending_both_orderings_unwind_idle_stdin() {
        use hogman_dag::ALPN_STREAM;
        use hogman_net::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::stream::{
            StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind,
        };
        use std::net::{Ipv4Addr, SocketAddr};
        use std::time::Duration;

        hogman_net::ensure_crypto_provider();
        let pen_id = [0x79u8; 32];
        let mk_ep = |key_byte: u8, alpns: Vec<Vec<u8>>| async move {
            let mut cfg = PenEndpointConfig::new(pen_id, [key_byte; 32], Vec::new());
            cfg.allow_relay_disabled = true;
            cfg.https_probes = false;
            cfg.alpns = alpns;
            cfg.bind_addrs = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))];
            ManagedPenEndpoint::bind(cfg).await.expect("bind loopback")
        };

        let srv_ep = mk_ep(0x91, vec![ALPN_STREAM.to_vec()]).await;
        let cli_ep = mk_ep(0x92, Vec::new()).await;
        let srv_addr = srv_ep.local_addr().to_iroh_addr().unwrap();

        let srv_ep_bg = Arc::clone(&srv_ep);
        let srv_task = tokio::spawn(async move {
            let inc = srv_ep_bg.endpoint().accept().await.unwrap();
            let conn = inc.await.unwrap();
            for stop_before_fin in [true, false] {
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _ = StreamBindPreamble::read_from(&mut recv).await.unwrap();
                StreamBindAck::ok().write_to(&mut send).await.unwrap();
                if stop_before_fin {
                    // Ordering 1: STOP_SENDING(0) arrives BEFORE banner + FIN.
                    let _ = recv.stop(VarInt::from_u32(0));
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    send.write_all(b"stop-first\r\n").await.unwrap();
                    send.finish().unwrap();
                } else {
                    // Ordering 2: banner + FIN arrive BEFORE STOP_SENDING(0).
                    send.write_all(b"fin-first\r\n").await.unwrap();
                    send.finish().unwrap();
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = recv.stop(VarInt::from_u32(0));
                }
            }
            conn.closed().await;
        });

        let (cli_conn, _guard) =
            connect_stream_direct(cli_ep.endpoint(), srv_addr, Duration::from_secs(5))
                .await
                .unwrap();

        for expected in [b"stop-first\r\n".as_slice(), b"fin-first\r\n".as_slice()] {
            let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(
                &mut send,
                &mut recv,
                &StreamBindPreamble::new("win-stop").unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(ack, StreamBindAck::ok());

            let (client_pipe, daemon_pipe) = tokio::io::duplex(4096);
            let (cp_read, cp_write) = tokio::io::split(client_pipe);
            let (dp_read, dp_write) = tokio::io::split(daemon_pipe);
            let (_idle_stdin_tx, idle_stdin_rx) = tokio::io::duplex(64);
            let mut stdout_buf = Vec::new();

            let daemon_task = tokio::spawn(splice_quic_and_framed_pipe(
                send,
                recv,
                dp_read,
                dp_write,
                CancellationToken::new(),
            ));

            tokio::time::timeout(
                Duration::from_secs(1),
                splice_framed_pipe_and_stdio(
                    cp_read,
                    cp_write,
                    Vec::new(),
                    idle_stdin_rx,
                    &mut stdout_buf,
                    CancellationToken::new(),
                ),
            )
            .await
            .expect("framed stdio splice must exit within 1 s despite idle stdin")
            .unwrap();

            let clean = tokio::time::timeout(Duration::from_secs(1), daemon_task)
                .await
                .expect("daemon framed splice must exit within 1 s")
                .unwrap();
            assert!(clean);
            assert_eq!(stdout_buf, expected);
        }

        cli_conn.close(VarInt::from_u32(0), b"done");
        srv_task.await.unwrap();
        cli_ep.shutdown().await;
        srv_ep.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run038_e2e_hostd_uds_full_close_unwinds_framed_pipe_and_stdio_with_idle_stdin() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::Duration;

        use hogman_dag::test_support::DagFixture;
        use hogman_dag::{ALPN_STREAM, Ed25519SecretKey};
        use hogman_hostd::acl::{ALPN_REVOCATION_PUSH, AllowedPeers};
        use hogman_hostd::config::HostdConfig;
        use hogman_hostd::http_proxy::ShareCertResolver;
        use hogman_hostd::ssrf::{DialGuard, UpstreamPolicy};
        use hogman_hostd::stream_host::{StreamHostRegistry, StreamServiceSpec, StreamTarget};
        use hogman_hostd::{EmbeddedHostdOptions, HostdServer};
        use hogman_net::endpoint::{CaRootMode, ManagedPenEndpoint, PenEndpointConfig};
        use hogman_net::stream::{
            StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind,
        };
        use tokio::net::UnixListener;

        hogman_net::ensure_crypto_provider();
        let mut fx = DagFixture::new_pen_with_options("r038win", true, false);
        let peer1 = fx.add_device(false);

        let mk_ep = |sk: &Ed25519SecretKey, alpns: Vec<Vec<u8>>| {
            let group_id = *fx.group_id.as_bytes();
            let sk_bytes = *sk.as_bytes();
            async move {
                let mut cfg = PenEndpointConfig::new(group_id, sk_bytes, Vec::new());
                cfg.allow_relay_disabled = true;
                cfg.https_probes = false;
                cfg.ca_mode = CaRootMode::Embedded {
                    extra_roots: Vec::new(),
                };
                cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
                cfg.alpns = alpns;
                ManagedPenEndpoint::bind(cfg).await.unwrap()
            }
        };

        let host_ep = mk_ep(
            &fx.initial_device_sk,
            vec![ALPN_STREAM.to_vec(), ALPN_REVOCATION_PUSH.to_vec()],
        )
        .await;
        let cli_ep = mk_ep(&peer1.sk, Vec::new()).await;

        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let base =
            std::path::PathBuf::from("/tmp").join(format!("hm-r038-winf-{}", hex::encode(rnd)));
        let run_dir = base.join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = run_dir.join("backend.sock");

        let ln = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let close_gate = Arc::new(tokio::sync::Notify::new());
        let close_gate_bg = Arc::clone(&close_gate);
        let backend = tokio::spawn(async move {
            let (mut sock, _) = ln.accept().await.unwrap();
            close_gate_bg.notified().await;
            let _ = sock.write_all(b"win-banner-denied\r\n").await;
            let _ = sock.flush().await;
            drop(sock);
        });

        let registry = StreamHostRegistry::new();
        let dial_guard = DialGuard::new();
        let _reg = registry
            .register(
                StreamServiceSpec::new(
                    "ssh-win-uds",
                    StreamTarget::UnixSocket(sock_path.clone()),
                    AllowedPeers::AllPenMembers,
                )
                .with_concurrency_for_test(1, 1),
                &dial_guard,
            )
            .unwrap();

        let hostd_cfg = HostdConfig {
            group_id: fx.group_id,
            pen_slug: "r038win".to_owned(),
            pen_apex: "p.example".to_owned(),
            pinned_genesis_hash: Some(fx.state.genesis_hash()),
            pinned_pk_owner: Some(fx.owner_sk.public_key()),
            min_owner_epoch: 1,
            allowed_relay_urls: Vec::new(),
            allow_relay_disabled: true,
            allow_insecure_http: true,
            bind_addrs: vec!["127.0.0.1:0".parse().unwrap()],
            acme_storage_dir: None,
            acme: None,
            pen_slug_binding: None,
            admission_voucher: None,
            upstream_policy: UpstreamPolicy::default(),
            shares: Vec::new(),
            shares_file: None,
            cert_status_file: None,
            max_streams_per_peer: 8,
            max_requests_per_share: 8,
            tls_handshake_timeout_ms: 5_000,
            http_header_timeout_ms: 5_000,
        };
        let mut opts = EmbeddedHostdOptions::new(
            Arc::clone(&host_ep),
            Ed25519SecretKey::from_bytes(*fx.initial_device_sk.as_bytes()),
        );
        opts.dial_guard = dial_guard;
        opts.stream_registry = Some(Arc::clone(&registry));
        let server =
            HostdServer::start_embedded(hostd_cfg, fx.state.clone(), ShareCertResolver::new(), opts)
                .await
                .unwrap();

        let host_cancel = CancellationToken::new();
        let run_srv = Arc::clone(&server);
        let run_cancel = host_cancel.clone();
        let host_task = tokio::spawn(async move { run_srv.run(run_cancel).await });

        let (cli_conn, _direct_guard) = connect_stream_direct(
            cli_ep.endpoint(),
            server.local_addr().to_iroh_addr().unwrap(),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
        let ack = exchange_stream_bind(
            &mut send,
            &mut recv,
            &StreamBindPreamble::new("ssh-win-uds").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(ack, StreamBindAck::ok());
        close_gate.notify_one();

        let (client_pipe, daemon_pipe) = tokio::io::duplex(4096);
        let (cp_read, cp_write) = tokio::io::split(client_pipe);
        let (dp_read, dp_write) = tokio::io::split(daemon_pipe);
        let (_idle_stdin_tx, idle_stdin_rx) = tokio::io::duplex(64);
        let mut stdout_buf = Vec::new();

        let daemon_task = tokio::spawn(splice_quic_and_framed_pipe(
            send,
            recv,
            dp_read,
            dp_write,
            CancellationToken::new(),
        ));

        tokio::time::timeout(
            Duration::from_secs(1),
            splice_framed_pipe_and_stdio(
                cp_read,
                cp_write,
                Vec::new(),
                idle_stdin_rx,
                &mut stdout_buf,
                CancellationToken::new(),
            ),
        )
        .await
        .expect("framed stdio splice must exit within 1 s despite idle stdin")
        .unwrap();

        let clean = tokio::time::timeout(Duration::from_secs(1), daemon_task)
            .await
            .expect("daemon framed splice must exit within 1 s")
            .unwrap();
        assert!(clean);
        assert_eq!(stdout_buf, b"win-banner-denied\r\n");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while registry.get("ssh-win-uds").unwrap().active_streams() != 0 {
            assert!(tokio::time::Instant::now() < deadline);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        cli_conn.close(VarInt::from_u32(0), b"done");
        host_cancel.cancel();
        host_task.await.unwrap().unwrap();
        backend.await.unwrap();
        cli_ep.shutdown().await;
        host_ep.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }
}
