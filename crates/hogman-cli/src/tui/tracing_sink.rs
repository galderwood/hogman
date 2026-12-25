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

/// Hard per-event buffer cap (`16 KiB`) for [`TuiAwareWriter`] (`CC-08`).
pub const MAX_TRACING_EVENT_BYTES: usize = 16 * 1024;

const TRUNCATION_MARKER: &str = " [truncated]";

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
        truncated: bool,
    },
    TuiBuffer {
        buf: Vec<u8>,
        truncated: bool,
    },
    DaemonLogAndStderr {
        buf: Vec<u8>,
        truncated: bool,
        sink: Arc<RotatingDaemonLog>,
    },
}

/// Extra boundary slack captured beyond [`MAX_TRACING_EVENT_BYTES`] so token redaction
/// (`PIG-XXXX-XXXX`, `hoginv_...`, `hgd1....`) runs over complete boundary-straddling tokens
/// before final UTF-8 char-boundary truncation (`TR-08`).
const REDACT_BOUNDARY_SLACK_BYTES: usize = 64;

fn append_bounded(buf: &mut Vec<u8>, truncated: &mut bool, data: &[u8]) {
    let capture_limit = MAX_TRACING_EVENT_BYTES + REDACT_BOUNDARY_SLACK_BYTES;
    if buf.len().saturating_add(data.len()) > MAX_TRACING_EVENT_BYTES {
        *truncated = true;
    }
    let remaining = capture_limit.saturating_sub(buf.len());
    if remaining == 0 {
        return;
    }
    let take = data.len().min(remaining);
    buf.extend_from_slice(&data[..take]);
}

/// Drops any incomplete trailing UTF-8 byte sequence (1..=3 bytes) caused by an arbitrary byte cut
/// so `String::from_utf8_lossy` never injects a stray `\u{FFFD}` at the truncation boundary.
fn trim_incomplete_trailing_utf8(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    let mut start = end.saturating_sub(4);
    while start < end {
        match std::str::from_utf8(&bytes[start..end]) {
            Ok(_) => break,
            Err(err) if err.error_len().is_none() => {
                end = start + err.valid_up_to();
                break;
            }
            Err(err) => {
                start += err.valid_up_to() + err.error_len().unwrap_or(1);
            }
        }
    }
    &bytes[..end]
}

fn floor_char_boundary_idx(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn format_scrubbed_event(buf: &[u8], truncated: bool, preserve_newline: bool) -> String {
    let effective = if truncated {
        trim_incomplete_trailing_utf8(buf)
    } else {
        buf
    };
    let raw = String::from_utf8_lossy(effective);
    let scrubbed = crate::registry_client::redact_invite_tokens(&raw);
    if !truncated {
        return if preserve_newline {
            scrubbed
        } else {
            scrubbed.trim_end_matches(['\r', '\n']).to_owned()
        };
    }
    let cut = floor_char_boundary_idx(&scrubbed, MAX_TRACING_EVENT_BYTES);
    let trimmed = scrubbed[..cut].trim_end_matches(['\r', '\n']);
    if preserve_newline {
        format!("{trimmed}{TRUNCATION_MARKER}\n")
    } else {
        format!("{trimmed}{TRUNCATION_MARKER}")
    }
}

impl io::Write for TuiAwareWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stderr { buf, truncated }
            | Self::TuiBuffer { buf, truncated }
            | Self::DaemonLogAndStderr { buf, truncated, .. } => {
                append_bounded(buf, truncated, data);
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
            Self::TuiBuffer { buf, truncated } if !buf.is_empty() => {
                let line = format_scrubbed_event(buf, *truncated, false);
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
            Self::Stderr { buf, truncated } if !buf.is_empty() => {
                let scrubbed = format_scrubbed_event(buf, *truncated, true);
                let _ = io::Write::write_all(&mut io::stderr(), scrubbed.as_bytes());
            }
            Self::DaemonLogAndStderr {
                buf,
                truncated,
                sink,
            } if !buf.is_empty() => {
                let scrubbed = format_scrubbed_event(buf, *truncated, true);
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
                truncated: false,
            }
        } else if let Some(sink) = daemon_log_slot()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            TuiAwareWriter::DaemonLogAndStderr {
                buf: Vec::new(),
                truncated: false,
                sink,
            }
        } else {
            TuiAwareWriter::Stderr {
                buf: Vec::new(),
                truncated: false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::sync::Mutex as StdMutex;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    // Serialize tests that touch global `TUI_ACTIVE` / `TUI_LOG_TX` state.
    static SINK_TEST_LOCK: StdMutex<()> = StdMutex::new(());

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
    fn tui_aware_writer_caps_per_event_buffer_at_16kib_with_truncation_marker() {
        let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, mut rx) = mpsc::channel(4);
        activate_tui_tracing_sink(tx);

        {
            let mut w = TuiAwareMakeWriter.make_writer();
            let oversized = "x".repeat(MAX_TRACING_EVENT_BYTES + 4096);
            w.write_all(oversized.as_bytes()).unwrap();
        }
        deactivate_tui_tracing_sink();

        let line = rx.try_recv().expect("truncated event received");
        assert!(line.ends_with(TRUNCATION_MARKER));
        assert_eq!(
            line.len(),
            MAX_TRACING_EVENT_BYTES + TRUNCATION_MARKER.len()
        );
    }

    #[test]
    fn format_scrubbed_event_redacts_secrets_for_stderr_mode() {
        let out = format_scrubbed_event(
            b"WARN leaked hoginv_abc hgd1.door.secret PIG-AB12-CD34\n",
            false,
            true,
        );
        assert_eq!(
            out,
            "WARN leaked [REDACTED_INVITE_TOKEN] [REDACTED_DOOR_KEY] [REDACTED_CLAIM_CODE]\n"
        );
    }

    #[test]
    fn tr08_truncation_redacts_boundary_straddling_claim_code_and_avoids_replacement_char() {
        let _guard = SINK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, mut rx) = mpsc::channel(4);
        activate_tui_tracing_sink(tx);

        // 1. Claim code `PIG-1234-5678` starts 5 bytes before byte 16384 (after whitespace word
        //    boundary) and straddles the 16 KiB cap.
        {
            let mut w = TuiAwareMakeWriter.make_writer();
            let prefix = "a".repeat(MAX_TRACING_EVENT_BYTES - 6);
            let payload = format!("{prefix} PIG-1234-5678 trailing tail");
            w.write_all(payload.as_bytes()).unwrap();
        }
        // 2. 3-byte UTF-8 char '€' (0xE2 0x82 0xAC) straddles byte 16384.
        {
            let mut w = TuiAwareMakeWriter.make_writer();
            let prefix = "b".repeat(MAX_TRACING_EVENT_BYTES - 1);
            let payload = format!("{prefix}€€€ after");
            w.write_all(payload.as_bytes()).unwrap();
        }
        deactivate_tui_tracing_sink();

        let line1 = rx.try_recv().expect("claim-code event received");
        assert!(line1.ends_with(TRUNCATION_MARKER));
        assert!(
            !line1.contains("PIG-") && !line1.contains("1234") && !line1.contains("5678"),
            "boundary-straddling claim code must never leak partially unredacted: {:?}",
            &line1[line1.len().saturating_sub(64)..]
        );
        assert!(
            line1.len() <= MAX_TRACING_EVENT_BYTES + TRUNCATION_MARKER.len(),
            "truncated line exceeded cap"
        );

        let line2 = rx.try_recv().expect("utf8 event received");
        assert!(line2.ends_with(TRUNCATION_MARKER));
        assert!(
            !line2.contains('\u{FFFD}'),
            "UTF-8 truncation boundary must never emit U+FFFD replacement char"
        );
        assert!(
            line2.len() <= MAX_TRACING_EVENT_BYTES + TRUNCATION_MARKER.len(),
            "truncated utf8 line exceeded cap"
        );
    }
}
