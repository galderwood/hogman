//! TUI-aware `tracing_subscriber` writer that routes logs into the TUI console while
//! `hogman vt100` owns the alternate screen, preventing stderr corruption.

#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::mpsc;

use crate::daemon::RotatingDaemonLog;

/// Bounded channel capacity for TUI tracing log lines (`CC-08`).
pub const TUI_LOG_CHANNEL_CAPACITY: usize = 256;

/// Hard per-event buffer cap (`16 KiB`) for [`TuiAwareWriter`] (`CC-08`, `D-56`).
pub const MAX_TRACING_EVENT_BYTES: usize = 16 * 1024;

static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUI_LOG_TX: OnceLock<Mutex<Option<mpsc::Sender<String>>>> = OnceLock::new();
static TUI_LOG_DROPPED: AtomicUsize = AtomicUsize::new(0);
static TUI_LOG_DROPPED_DELTA: AtomicUsize = AtomicUsize::new(0);
static DAEMON_LOG_SINK: OnceLock<Mutex<Option<Arc<RotatingDaemonLog>>>> = OnceLock::new();

fn log_tx_slot() -> &'static Mutex<Option<mpsc::Sender<String>>> {
    TUI_LOG_TX.get_or_init(|| Mutex::new(None))
}

fn daemon_log_slot() -> &'static Mutex<Option<Arc<RotatingDaemonLog>>> {
    DAEMON_LOG_SINK.get_or_init(|| Mutex::new(None))
}

/// Activates routing of scrubbed `tracing` log lines into the rotating `0600` `daemon.log`
/// alongside stderr while `hogman daemon` runs (`G9`).
pub fn activate_daemon_log_sink(log: Arc<RotatingDaemonLog>) {
    let mut slot = daemon_log_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(log);
}

/// Deactivates the rotating `daemon.log` tracing sink on daemon shutdown.
pub fn deactivate_daemon_log_sink() {
    let mut slot = daemon_log_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
}

/// Returns `true` while the interactive VT100 TUI owns the alternate screen.
pub fn is_tui_active() -> bool {
    TUI_ACTIVE.load(Ordering::Acquire)
}

/// Returns the total number of tracing events dropped due to a full TUI channel since the
/// current TUI sink was activated.
pub fn tui_tracing_dropped_count() -> usize {
    TUI_LOG_DROPPED.load(Ordering::Acquire)
}

/// Atomically takes and clears the number of tracing events dropped since the last drain tick.
pub(crate) fn take_tui_tracing_dropped_delta() -> usize {
    TUI_LOG_DROPPED_DELTA.swap(0, Ordering::AcqRel)
}

/// Activates routing of `tracing` log events into bounded `tx` instead of `stderr`.
pub fn activate_tui_tracing_sink(tx: mpsc::Sender<String>) {
    let mut slot = log_tx_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(tx);
    TUI_LOG_DROPPED.store(0, Ordering::Release);
    TUI_LOG_DROPPED_DELTA.store(0, Ordering::Release);
    TUI_ACTIVE.store(true, Ordering::Release);
}

/// Restores `tracing` output back to `stderr` when leaving the alternate screen.
pub fn deactivate_tui_tracing_sink() {
    TUI_ACTIVE.store(false, Ordering::Release);
    let mut slot = log_tx_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = None;
}

/// [`tracing_subscriber::fmt::MakeWriter`] that writes to `stderr` normally and diverts log
/// lines to the active TUI channel while [`is_tui_active`] is `true`.
#[derive(Debug, Default, Clone, Copy)]
pub struct TuiAwareMakeWriter;

/// Per-event writer produced by [`TuiAwareMakeWriter`].
#[derive(Debug)]
pub enum TuiAwareWriter {
    Stderr {
        buf: Vec<u8>,
        total_bytes: usize,
    },
    TuiBuffer {
        buf: Vec<u8>,
        total_bytes: usize,
    },
    DaemonLogAndStderr {
        buf: Vec<u8>,
        total_bytes: usize,
        sink: Arc<RotatingDaemonLog>,
    },
}

fn append_bounded(buf: &mut Vec<u8>, total_bytes: &mut usize, data: &[u8]) {
    *total_bytes = total_bytes.saturating_add(data.len());
    if *total_bytes > MAX_TRACING_EVENT_BYTES {
        // D-56: omit oversized events wholesale without retaining payload bytes so no secret
        // token (including long `hgd1.` door keys or `hoginv_` invites) can ever be split at a
        // cut boundary and survive redaction.
        buf.clear();
        return;
    }
    buf.extend_from_slice(data);
}

fn format_scrubbed_event(buf: &[u8], total_bytes: usize, preserve_newline: bool) -> String {
    if total_bytes > MAX_TRACING_EVENT_BYTES {
        return if preserve_newline {
            format!(
                "<tracing event omitted: {total_bytes} bytes exceeds {MAX_TRACING_EVENT_BYTES}>\n"
            )
        } else {
            format!(
                "<tracing event omitted: {total_bytes} bytes exceeds {MAX_TRACING_EVENT_BYTES}>"
            )
        };
    }
    let raw = String::from_utf8_lossy(buf);
    let scrubbed = crate::registry_client::redact_invite_tokens(&raw);
    if preserve_newline {
        scrubbed
    } else {
        scrubbed.trim_end_matches(['\r', '\n']).to_owned()
    }
}

impl io::Write for TuiAwareWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stderr { buf, total_bytes }
            | Self::TuiBuffer { buf, total_bytes }
            | Self::DaemonLogAndStderr {
                buf, total_bytes, ..
            } => {
                append_bounded(buf, total_bytes, data);
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TuiAwareWriter {
    fn drop(&mut self) {
        match self {
            Self::TuiBuffer { buf, total_bytes } if *total_bytes > 0 => {
                let line = format_scrubbed_event(buf, *total_bytes, false);
                if !line.is_empty()
                    && let Some(tx) = log_tx_slot()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone()
                    && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(line)
                {
                    TUI_LOG_DROPPED.fetch_add(1, Ordering::AcqRel);
                    TUI_LOG_DROPPED_DELTA.fetch_add(1, Ordering::AcqRel);
                }
            }
            Self::Stderr { buf, total_bytes } if *total_bytes > 0 => {
                let scrubbed = format_scrubbed_event(buf, *total_bytes, true);
                let _ = io::Write::write_all(&mut io::stderr(), scrubbed.as_bytes());
            }
            Self::DaemonLogAndStderr {
                buf,
                total_bytes,
                sink,
            } if *total_bytes > 0 => {
                let scrubbed = format_scrubbed_event(buf, *total_bytes, true);
                let _ = sink.write_scrubbed_bytes(scrubbed.as_bytes());
                let _ = io::Write::write_all(&mut io::stderr(), scrubbed.as_bytes());
            }
            _ => {}
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TuiAwareMakeWriter {
    type Writer = TuiAwareWriter;

    fn make_writer(&'a self) -> Self::Writer {
        if is_tui_active() {
            TuiAwareWriter::TuiBuffer {
                buf: Vec::new(),
                total_bytes: 0,
            }
        } else if let Some(sink) = daemon_log_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            TuiAwareWriter::DaemonLogAndStderr {
                buf: Vec::new(),
                total_bytes: 0,
                sink,
            }
        } else {
            TuiAwareWriter::Stderr {
                buf: Vec::new(),
                total_bytes: 0,
            }
        }
    }
}

#[cfg(test)]
pub(super) static SINK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use std::io::Write;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[test]
    fn bounded_tui_tracing_channel_drops_excess_and_tracks_counter() {
        let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, mut rx) = mpsc::channel(4);
        activate_tui_tracing_sink(tx);
        assert_eq!(tui_tracing_dropped_count(), 0);

        for i in 0..7 {
            let mut w = TuiAwareMakeWriter.make_writer();
            writeln!(w, "WARN event-{i} secret=hoginv_tok123 PIG-AB12-CD34").unwrap();
        }
        deactivate_tui_tracing_sink();

        assert_eq!(tui_tracing_dropped_count(), 3);
        assert_eq!(take_tui_tracing_dropped_delta(), 3);
        assert_eq!(take_tui_tracing_dropped_delta(), 0);

        let mut received = Vec::new();
        while let Ok(line) = rx.try_recv() {
            received.push(line);
        }
        assert_eq!(received.len(), 4);
        assert!(received[0].contains("[REDACTED_INVITE_TOKEN]"));
        assert!(received[0].contains("[REDACTED_CLAIM_CODE]"));
        assert!(!received[0].contains("hoginv_tok123"));
        assert!(!received[0].contains("PIG-AB12-CD34"));
    }

    #[test]
    fn tui_aware_writer_omits_oversized_events_under_d56_sentinel() {
        let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, mut rx) = mpsc::channel(4);
        activate_tui_tracing_sink(tx);

        let oversized_len = MAX_TRACING_EVENT_BYTES + 4096;
        {
            let mut w = TuiAwareMakeWriter.make_writer();
            let oversized = "x".repeat(oversized_len);
            w.write_all(oversized.as_bytes()).unwrap();
        }
        deactivate_tui_tracing_sink();

        let line = rx.try_recv().expect("omitted event sentinel received");
        assert_eq!(
            line,
            format!(
                "<tracing event omitted: {oversized_len} bytes exceeds {MAX_TRACING_EVENT_BYTES}>"
            )
        );
    }

    #[test]
    fn format_scrubbed_event_redacts_secrets_for_stderr_mode() {
        let raw = b"WARN leaked hoginv_abc hgd1.door.secret PIG-AB12-CD34\n";
        let out = format_scrubbed_event(raw, raw.len(), true);
        assert_eq!(
            out,
            "WARN leaked [REDACTED_INVITE_TOKEN] [REDACTED_DOOR_KEY] [REDACTED_CLAIM_CODE]\n"
        );
    }

    #[test]
    fn tr08_oversized_event_with_boundary_secrets_emits_sentinel_with_zero_payload() {
        let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, mut rx) = mpsc::channel(4);
        activate_tui_tracing_sink(tx);

        // 1. Long `hgd1.` door key + `PIG-1234-5678` starting near byte 16384.
        let payload1 = format!(
            "{} hgd1.{}.{}.{} PIG-1234-5678",
            "a".repeat(MAX_TRACING_EVENT_BYTES - 20),
            "A".repeat(40),
            "B".repeat(40),
            "C".repeat(40),
        );
        {
            let mut w = TuiAwareMakeWriter.make_writer();
            w.write_all(payload1.as_bytes()).unwrap();
        }
        // 2. Multi-byte UTF-8 char '€' straddling byte 16384.
        let payload2 = format!("{}€€€ after", "b".repeat(MAX_TRACING_EVENT_BYTES - 1));
        {
            let mut w = TuiAwareMakeWriter.make_writer();
            w.write_all(payload2.as_bytes()).unwrap();
        }
        deactivate_tui_tracing_sink();

        let line1 = rx.try_recv().expect("oversized secret sentinel received");
        assert_eq!(
            line1,
            format!(
                "<tracing event omitted: {} bytes exceeds {MAX_TRACING_EVENT_BYTES}>",
                payload1.len()
            )
        );
        assert!(!line1.contains("hgd1.") && !line1.contains("PIG-") && !line1.contains("aaaa"));

        let line2 = rx.try_recv().expect("oversized utf8 sentinel received");
        assert_eq!(
            line2,
            format!(
                "<tracing event omitted: {} bytes exceeds {MAX_TRACING_EVENT_BYTES}>",
                payload2.len()
            )
        );
        assert!(!line2.contains('\u{FFFD}') && !line2.contains("bbbb"));
    }
}
