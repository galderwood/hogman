//! Bidirectional `ALPN_STREAM` QUIC bi-stream splicing (`STOP_SENDING`-safe, cancellation-safe).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iroh::endpoint::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

/// Copy buffer size per direction during raw bidirectional stream splicing (`64 KiB`, `PERF-006`).
const SPLICE_BUF_BYTES: usize = 64 * 1024;

/// Application QUIC reset/stop code used when cancelling a stream due to teardown or policy.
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

/// Splices a bound `ALPN_STREAM` QUIC bi-stream `(send, recv)` with an arbitrary local
/// `(local_read, local_write)` pair, optionally flushing `initial_client_bytes` to `send`
/// first, propagating half-closes cleanly, and aborting immediately on `cancel`.
pub async fn splice_quic_and_stream<R, W>(
    mut send: SendStream,
    recv: RecvStream,
    mut local_read: R,
    mut local_write: W,
    initial_client_bytes: Vec<u8>,
    cancel: CancellationToken,
) where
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
                return;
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
                        let _ = tokio::select! {
                            biased;
                            _ = io_err_b.cancelled() => Ok(None),
                            res = &mut stopped => res,
                        };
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
