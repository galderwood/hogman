//! Bidirectional `ALPN_STREAM` QUIC bi-stream splicing (`STOP_SENDING`-safe, cancellation-safe)
//! and symmetric graceful drain barrier for dedicated single-stream ephemeral connections.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Copy buffer size per direction during raw bidirectional stream splicing (`64 KiB`, `PERF-006`).
const SPLICE_BUF_BYTES: usize = 64 * 1024;

/// Application QUIC reset/stop/close code used when cancelling a stream due to teardown or policy.
const STREAM_ABORT_CODE: u32 = 1;

/// Application QUIC close code used when closing a cleanly drained ephemeral connection.
const EPHEMERAL_CLOSE_CODE_CLEAN: u32 = 0;

/// Maximum duration an ephemeral `ALPN_STREAM` endpoint waits for the peer's drain-ack signal
/// after completing its own bidirectional splice cleanly (`#6712`).
pub const EPHEMERAL_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);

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

/// Splices a bound `ALPN_STREAM` QUIC bi-stream `(send, recv)` with an arbitrary local
/// `(local_read, local_write)` pair, optionally flushing `initial_client_bytes` to `send`
/// first, propagating half-closes cleanly, and aborting immediately on `cancel`.
///
/// Returns `true` (`completed_cleanly`) iff `quic_to_local` reached clean `Ok(None)` EOF and
/// flushed/shut down `local_write`, `local_to_quic` finished without fatal I/O or transport
/// error, and `cancel` did not fire.
pub async fn splice_quic_and_stream<R, W>(
    mut send: SendStream,
    recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    initial_client_bytes: Vec<u8>,
    cancel: CancellationToken,
) -> bool
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    let mut send_already_stopped = false;
    if !initial_client_bytes.is_empty() {
        enum InitialWriteOutcome {
            Ok,
            Stopped,
            Fatal,
        }
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => InitialWriteOutcome::Fatal,
            res = send.write_all(&initial_client_bytes) => match res {
                Ok(()) => InitialWriteOutcome::Ok,
                Err(iroh::endpoint::WriteError::Stopped(_)) => InitialWriteOutcome::Stopped,
                Err(_) => InitialWriteOutcome::Fatal,
            },
        };
        match outcome {
            InitialWriteOutcome::Ok => {}
            InitialWriteOutcome::Stopped => {
                // Peer sent STOP_SENDING early (e.g. HTTP 413/400/401/502): keep `recv` alive so
                // `quic_to_local` drains the full error response to EOF + shutdown.
                send_already_stopped = true;
            }
            InitialWriteOutcome::Fatal => {
                let _ = send.reset(VarInt::from_u32(STREAM_ABORT_CODE));
                let mut recv = recv;
                let _ = recv.stop(VarInt::from_u32(STREAM_ABORT_CODE));
                return false;
            }
        }
    }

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
                _ = io_err_a.cancelled() => return false,
                res = recv_guard.recv.read(&mut buf) => res,
            };
            match read_res {
                Ok(None) => {
                    if local_write.flush().await.is_err() {
                        io_err_a.cancel();
                        return false;
                    }
                    let _ = local_write.shutdown().await;
                    return true;
                }
                Ok(Some(n)) => {
                    if local_write.write_all(&buf[..n]).await.is_err()
                        || local_write.flush().await.is_err()
                    {
                        io_err_a.cancel();
                        return false;
                    }
                }
                Err(_) => {
                    io_err_a.cancel();
                    return false;
                }
            }
        }
    };

    let io_err_b = io_err_cancel.clone();
    let local_to_quic = async move {
        if send_already_stopped {
            return;
        }
        let stopped = send_guard.send.stopped();
        tokio::pin!(stopped);
        let mut buf = vec![0u8; SPLICE_BUF_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = io_err_b.cancelled() => return,
                stop_res = &mut stopped => {
                    match stop_res {
                        Ok(_) => {
                            // Peer sent STOP_SENDING (e.g. early HTTP 413/400/401/502) or stream
                            // finished cleanly: exit local_to_quic WITHOUT cancelling io_err_b so
                            // quic_to_local drains the complete response to EOF and releases permits.
                            return;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                res = local_read.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    if send_guard.send.finish().is_ok() {
                        // Wait until the peer's QUIC transport acknowledges all transmitted bytes
                        // and the FIN (or sends STOP_SENDING / closes) so callers that close a
                        // single-stream connection right after splicing cannot truncate in-flight
                        // STREAM frames with an early CONNECTION_CLOSE.
                        let stop_res = tokio::select! {
                            biased;
                            _ = io_err_b.cancelled() => Ok(None),
                            res = &mut stopped => res,
                        };
                        if stop_res.is_err() {
                            io_err_b.cancel();
                        }
                    }
                    return;
                }
                Ok(n) => {
                    match send_guard.send.write_all(&buf[..n]).await {
                        Ok(()) => {}
                        Err(iroh::endpoint::WriteError::Stopped(_)) => {
                            // Peer sent STOP_SENDING: exit cleanly without cancelling quic_to_local!
                            return;
                        }
                        Err(_) => {
                            io_err_b.cancel();
                            return;
                        }
                    }
                }
                Err(_) => {
                    io_err_b.cancel();
                    return;
                }
            }
        }
    };

    {
        let copy_both = async move { tokio::join!(quic_to_local, local_to_quic) };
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

/// Coordinates symmetric, zero-stall graceful teardown on a dedicated single-stream ephemeral
/// `ALPN_STREAM` QUIC connection after `splice_quic_and_stream` (Unix) or
/// `splice_quic_and_framed_pipe` (Windows) returns (`#6712` Watch Item #1).
///
/// Why this is required:
/// - `SendStream::finish()` + `SendStream::stopped()` resolves as soon as the peer's QUIC
///   transport ACKs the FIN into its `8–16 MiB` `RecvStream` buffer — BEFORE a slower peer's
///   application reader finishes draining that buffer into local stdout / IPC.
/// - Closing `conn` immediately after `splice` therefore races the slow peer's `RecvStream::read`
///   with `CONNECTION_CLOSE`, truncating up to the full receive window.
///
/// Protocol (identical on listener and dialer):
/// - If `!completed_cleanly || cancel.is_cancelled()`: immediately closes `conn` with error code
///   `1` (`0 ms`, preserving instant revocation / Ctrl-C / abort teardown).
/// - Otherwise (`completed_cleanly == true`, meaning this side has ALREADY drained the peer's
///   `RecvStream` to `Ok(None)` EOF and flushed/shut down `local_write`):
///   1. Opens one empty 0-byte FIN-only bi-stream (`open_bi` + `finish`) signaling *"I have
///      drained your data stream completely into my local output."*
///   2. Concurrently waits (bounded by [`EPHEMERAL_GRACEFUL_DRAIN_TIMEOUT`] = `15 s`) for:
///      - the peer's 0-byte drain-ack bi-stream (`conn.accept_bi()`), OR
///      - `conn.closed()` (peer already closed cleanly after seeing our drain-ack), OR
///      - `cancel.cancelled()` (revocation / shutdown -> immediate abort close with code `1`).
///   3. Closes `conn` cleanly with code `0`.
pub async fn graceful_ephemeral_drain_and_close(
    conn: &Connection,
    completed_cleanly: bool,
    cancel: &CancellationToken,
) {
    graceful_ephemeral_drain_and_close_with_timeout(
        conn,
        completed_cleanly,
        cancel,
        EPHEMERAL_GRACEFUL_DRAIN_TIMEOUT,
    )
    .await;
}

async fn graceful_ephemeral_drain_and_close_with_timeout(
    conn: &Connection,
    completed_cleanly: bool,
    cancel: &CancellationToken,
    timeout: Duration,
) {
    if !completed_cleanly || cancel.is_cancelled() {
        conn.close(VarInt::from_u32(STREAM_ABORT_CODE), b"ephemeral stream aborted");
        return;
    }

    let deadline = tokio::time::Instant::now() + timeout;

    // Hold `(s, r)` until after `conn.close(...)` so dropping `r` does not queue a spurious
    // `STOP_SENDING` frame before teardown.
    let drain_ack_stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            conn.close(VarInt::from_u32(STREAM_ABORT_CODE), b"ephemeral stream aborted");
            return;
        }
        _ = conn.closed() => {
            conn.close(VarInt::from_u32(EPHEMERAL_CLOSE_CODE_CLEAN), b"ephemeral stream ended");
            return;
        }
        res = tokio::time::timeout_at(deadline, conn.open_bi()) => match res {
            Ok(Ok((mut s, r))) => {
                let _ = s.finish();
                Some((s, r))
            }
            Ok(Err(_)) | Err(_) => None,
        },
    };

    if drain_ack_stream.is_some() {
        let aborted = tokio::select! {
            biased;
            _ = cancel.cancelled() => true,
            _ = conn.closed() => false,
            _ = tokio::time::timeout_at(deadline, conn.accept_bi()) => false,
        };
        if aborted {
            conn.close(VarInt::from_u32(STREAM_ABORT_CODE), b"ephemeral stream aborted");
            drop(drain_ack_stream);
            return;
        }
    }

    conn.close(VarInt::from_u32(EPHEMERAL_CLOSE_CODE_CLEAN), b"ephemeral stream ended");
    drop(drain_ack_stream);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ALPN_STREAM;
    use crate::endpoint::{ManagedPenEndpoint, PenEndpointConfig};
    use crate::stream::{
        StreamBindAck, StreamBindPreamble, connect_stream_direct, exchange_stream_bind,
        spawn_stream_path_window_adjuster,
    };

    async fn bind_loopback_ep(pen_id: [u8; 32], key_byte: u8, alpns: Vec<Vec<u8>>) -> Arc<ManagedPenEndpoint> {
        crate::ensure_crypto_provider();
        let mut cfg = PenEndpointConfig::new(pen_id, [key_byte; 32], Vec::new());
        cfg.allow_relay_disabled = true;
        cfg.https_probes = false;
        cfg.alpns = alpns;
        cfg.bind_addrs = vec!["127.0.0.1:0".parse().unwrap()];
        ManagedPenEndpoint::bind(cfg).await.expect("bind loopback endpoint")
    }

    #[tokio::test]
    async fn graceful_ephemeral_drain_completes_promptly_for_bidirectional_and_aborts_immediately_on_cancel() {
        let pen_id = [0x67u8; 32];
        let server_ep = bind_loopback_ep(pen_id, 0x71, vec![ALPN_STREAM.to_vec()]).await;
        let client_ep = bind_loopback_ep(pen_id, 0x72, Vec::new()).await;
        let server_addr = server_ep.local_addr().to_iroh_addr().unwrap();

        // Case 1: Symmetric clean completion finishes in < 500 ms (zero 15 s stall).
        {
            let srv_ep = Arc::clone(&server_ep);
            let srv = tokio::spawn(async move {
                let inc = srv_ep.endpoint().accept().await.unwrap();
                let conn = inc.await.unwrap();
                let adj = spawn_stream_path_window_adjuster(conn.clone());
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _ = StreamBindPreamble::read_from(&mut recv).await.unwrap();
                StreamBindAck::ok().write_to(&mut send).await.unwrap();

                let (mut local_peer, local_splice) = tokio::io::duplex(64 * 1024);
                let (lr, lw) = tokio::io::split(local_splice);
                let peer_io = tokio::spawn(async move {
                    let mut got = Vec::new();
                    local_peer.read_to_end(&mut got).await.unwrap();
                    assert_eq!(got, b"ping-data");
                    local_peer.write_all(b"pong-data").await.unwrap();
                    local_peer.shutdown().await.unwrap();
                });

                let cancel = CancellationToken::new();
                let clean = splice_quic_and_stream(send, recv, lr, lw, Vec::new(), cancel.clone()).await;
                assert!(clean, "server bidirectional splice must complete cleanly");
                let drain_start = tokio::time::Instant::now();
                graceful_ephemeral_drain_and_close(&conn, clean, &cancel).await;
                assert!(
                    drain_start.elapsed() < Duration::from_millis(500),
                    "server graceful drain stalled: {:?}",
                    drain_start.elapsed()
                );
                peer_io.await.unwrap();
                adj.abort();
            });

            let (cli_conn, _guard) =
                connect_stream_direct(client_ep.endpoint(), server_addr.clone(), Duration::from_secs(3))
                    .await
                    .unwrap();
            let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
            let ack = exchange_stream_bind(&mut send, &mut recv, &StreamBindPreamble::new("eph").unwrap())
                .await
                .unwrap();
            assert_eq!(ack, StreamBindAck::ok());

            let (mut local_peer, local_splice) = tokio::io::duplex(64 * 1024);
            let (lr, lw) = tokio::io::split(local_splice);
            let peer_io = tokio::spawn(async move {
                local_peer.write_all(b"ping-data").await.unwrap();
                local_peer.shutdown().await.unwrap();
                let mut got = Vec::new();
                local_peer.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"pong-data");
            });

            let cancel = CancellationToken::new();
            let clean = splice_quic_and_stream(send, recv, lr, lw, Vec::new(), cancel.clone()).await;
            assert!(clean, "client bidirectional splice must complete cleanly");
            let drain_start = tokio::time::Instant::now();
            graceful_ephemeral_drain_and_close(&cli_conn, clean, &cancel).await;
            assert!(
                drain_start.elapsed() < Duration::from_millis(500),
                "client graceful drain stalled: {:?}",
                drain_start.elapsed()
            );
            peer_io.await.unwrap();
            srv.await.unwrap();
        }

        // Case 2: Cancellation during the 15 s drain wait aborts immediately (< 500 ms) with code 1.
        {
            let (srv_ready_tx, srv_ready_rx) = tokio::sync::oneshot::channel();
            let srv_ep = Arc::clone(&server_ep);
            let srv = tokio::spawn(async move {
                let inc = srv_ep.endpoint().accept().await.unwrap();
                let conn = inc.await.unwrap();
                let (mut send, mut recv) = conn.accept_bi().await.unwrap();
                let _ = StreamBindPreamble::read_from(&mut recv).await.unwrap();
                StreamBindAck::ok().write_to(&mut send).await.unwrap();
                // Intentionally hold conn open without opening a drain-ack bi-stream!
                let _ = srv_ready_tx.send(());
                let closed = tokio::time::timeout(Duration::from_secs(3), conn.closed())
                    .await
                    .expect("peer must observe abort close promptly");
                assert!(
                    matches!(
                        closed,
                        iroh::endpoint::ConnectionError::ApplicationClosed(ref ac)
                            if ac.error_code == VarInt::from_u32(STREAM_ABORT_CODE)
                    ),
                    "expected ApplicationClosed(1) on cancel during drain, got {closed:?}"
                );
            });

            let (cli_conn, _guard) =
                connect_stream_direct(client_ep.endpoint(), server_addr, Duration::from_secs(3))
                    .await
                    .unwrap();
            let (mut send, mut recv) = cli_conn.open_bi().await.unwrap();
            let _ = exchange_stream_bind(&mut send, &mut recv, &StreamBindPreamble::new("eph").unwrap())
                .await
                .unwrap();
            srv_ready_rx.await.unwrap();

            let cancel = CancellationToken::new();
            let cancel_trigger = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                cancel_trigger.cancel();
            });

            let started = tokio::time::Instant::now();
            graceful_ephemeral_drain_and_close_with_timeout(
                &cli_conn,
                true,
                &cancel,
                Duration::from_secs(15),
            )
            .await;
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "cancel during drain must abort immediately, took {:?}",
                started.elapsed()
            );
            srv.await.unwrap();
        }

        client_ep.shutdown().await;
        server_ep.shutdown().await;
    }
}
