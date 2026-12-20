//! TUI-aware `tracing_subscriber` writer that routes logs into the TUI console while
//! `hogman vt100` owns the alternate screen, preventing stderr corruption.

#![forbid(unsafe_code)]

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use tokio::sync::mpsc;

static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUI_LOG_TX: OnceLock<Mutex<Option<mpsc::UnboundedSender<String>>>> = OnceLock::new();

fn log_tx_slot() -> &'static Mutex<Option<mpsc::UnboundedSender<String>>> {
    TUI_LOG_TX.get_or_init(|| Mutex::new(None))
}

/// Returns `true` while the interactive VT100 TUI owns the alternate screen.
pub fn is_tui_active() -> bool {
    TUI_ACTIVE.load(Ordering::Acquire)
}

/// Activates routing of `tracing` log events into `tx` instead of `stderr`.
pub fn activate_tui_tracing_sink(tx: mpsc::UnboundedSender<String>) {
    let mut slot = log_tx_slot().lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(tx);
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
    Stderr(io::Stderr),
    TuiBuffer { buf: Vec<u8> },
}

impl io::Write for TuiAwareWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stderr(stderr) => stderr.write(data),
            Self::TuiBuffer { buf } => {
                buf.extend_from_slice(data);
                Ok(data.len())
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stderr(stderr) => stderr.flush(),
            Self::TuiBuffer { .. } => Ok(()),
        }
    }
}

impl Drop for TuiAwareWriter {
    fn drop(&mut self) {
        if let Self::TuiBuffer { buf } = self
            && !buf.is_empty()
        {
            let text = String::from_utf8_lossy(buf);
            let trimmed = text.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty()
                && let Some(tx) = log_tx_slot()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
            {
                let _ = tx.send(trimmed.to_owned());
            }
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TuiAwareMakeWriter {
    type Writer = TuiAwareWriter;

    fn make_writer(&'a self) -> Self::Writer {
        if is_tui_active() {
            TuiAwareWriter::TuiBuffer { buf: Vec::new() }
        } else {
            TuiAwareWriter::Stderr(io::stderr())
        }
    }
}
