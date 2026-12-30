//! Pure-Rust (`#![forbid(unsafe_code)]`) cross-platform `crossterm` raw-mode secret prompt engine.
//!
//! Isolated inside `hogman-tui` alongside `ratatui`/`crossterm` so `hogman-cli` and all lower
//! crates remain strictly free of direct terminal-backend dependencies.

use std::io::{self, BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

/// Maximum permitted byte length of a single secret line read via
/// [`read_structured_secret_line_masked`] (`1 KiB`). Inputs exceeding this bound are rejected
/// fail-closed without truncation.
pub const MAX_SECRET_LINE_BYTES: u64 = 1024;

/// Fixed 5-column pulsing frames rendered for non-length-leaking password prompts.
pub const PULSE_FRAMES: [&str; 3] = ["[•  ]", "[ • ]", "[  •]"];
const PULSE_BACKSPACE: &[u8] = b"\x08\x08\x08\x08\x08";
const PULSE_ERASE: &[u8] = b"\x08\x08\x08\x08\x08     \x08\x08\x08\x08\x08";

/// Feedback strategy for interactive raw-mode secret prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFeedbackMode {
    /// Emit zero bytes (used when stderr is not a TTY).
    None,
    /// Emit one `*` per inserted character and `\x08 \x08` per backspace (structured secrets:
    /// door keys, claim codes, 24-word recovery phrases).
    MaskStars,
    /// Emit a fixed 5-column pulsing indicator (`[•  ]` / `[ • ]` / `[  •]`) that advances on
    /// edits and erases completely on empty/submit/cancel/error so password length is never leaked.
    FixedPulse,
}

/// Validates that stdin is an interactive TTY before enabling raw mode for a secret prompt,
/// failing closed with `fallback_hint` otherwise.
pub fn ensure_tty_for_secret_prompt(
    stdin_is_tty: bool,
    fallback_hint: &str,
) -> anyhow::Result<()> {
    if !stdin_is_tty {
        anyhow::bail!("failed to disable terminal echo; {fallback_hint}");
    }
    Ok(())
}

/// Races a blocking secret read receiver against a cancellation/SIGINT future while holding
/// `guard`, guaranteeing `guard` is dropped (restoring terminal raw mode and bracketed paste)
/// BEFORE returning.
pub async fn read_secret_with_guard_and_cancel<G, C>(
    guard: G,
    rx: tokio::sync::oneshot::Receiver<io::Result<Zeroizing<String>>>,
    cancel: C,
) -> anyhow::Result<Zeroizing<String>>
where
    C: std::future::Future<Output = ()>,
{
    let outcome = tokio::select! {
        biased;
        _ = cancel => Err(anyhow::anyhow!("canceled by interrupt")),
        res = rx => match res {
            Ok(Ok(secret)) => Ok(secret),
            Ok(Err(err)) => Err(err.into()),
            Err(_) => Err(anyhow::anyhow!("stdin reader closed unexpectedly")),
        },
    };
    drop(guard);
    outcome
}

/// Reads a single newline-terminated secret line from `reader` bounded strictly to
/// `max_bytes` using `Read::take(max_bytes + 1)`, rejecting oversized inputs without
/// truncating and zeroizing the raw buffer on drop.
pub fn read_bounded_secret_line<R: BufRead>(
    reader: R,
    max_bytes: u64,
) -> io::Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::new());
    let n = reader
        .take(max_bytes.saturating_add(1))
        .read_until(b'\n', &mut raw)?;
    if (n as u64) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("secret input exceeds {max_bytes}-byte limit"),
        ));
    }
    let text = std::str::from_utf8(&raw).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "secret input is not valid UTF-8",
        )
    })?;
    Ok(Zeroizing::new(text.trim().to_owned()))
}

/// Step outcome returned by [`apply_secret_key_event`] when processing one terminal event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKeyStep {
    NoOp,
    Inserted(usize),
    Backspaced(bool),
    Submit,
    InsertedAndSubmit(usize),
    Cancel,
}

/// Applies a single `crossterm::event::Event` to `buf` without echoing, strictly enforcing
/// `max_bytes` without silent truncation:
/// - Handles `KeyEventKind::Press` keystrokes only (ignoring `Release` / `Repeat` so Windows
///   console release events never double characters).
/// - Supports `Enter` (and Ctrl+M / Ctrl+J) to submit, `Backspace` (and Ctrl+H) to delete,
///   `Esc` and `Ctrl+C` to zeroize and abort cleanly, printable characters (including Windows
///   AltGr where both `CONTROL` and `ALT` modifiers are set), and single-line `Event::Paste`
///   payloads.
pub fn apply_secret_key_event(
    buf: &mut Zeroizing<String>,
    event: Event,
    max_bytes: usize,
) -> io::Result<SecretKeyStep> {
    match event {
        Event::Key(key) => {
            if key.kind != KeyEventKind::Press {
                return Ok(SecretKeyStep::NoOp);
            }
            let ctrl_only = key.modifiers.contains(KeyModifiers::CONTROL)
                && !key.modifiers.contains(KeyModifiers::ALT);
            let alt_only = key.modifiers.contains(KeyModifiers::ALT)
                && !key.modifiers.contains(KeyModifiers::CONTROL);
            if ctrl_only {
                return match key.code {
                    KeyCode::Char('c') | KeyCode::Char('C') => {
                        buf.zeroize();
                        Ok(SecretKeyStep::Cancel)
                    }
                    KeyCode::Char('m')
                    | KeyCode::Char('M')
                    | KeyCode::Char('j')
                    | KeyCode::Char('J') => Ok(SecretKeyStep::Submit),
                    KeyCode::Char('h') | KeyCode::Char('H') => {
                        if buf.pop().is_some() {
                            Ok(SecretKeyStep::Backspaced(buf.is_empty()))
                        } else {
                            Ok(SecretKeyStep::NoOp)
                        }
                    }
                    _ => Ok(SecretKeyStep::NoOp),
                };
            }
            if alt_only {
                return Ok(SecretKeyStep::NoOp);
            }
            match key.code {
                KeyCode::Esc => {
                    buf.zeroize();
                    Ok(SecretKeyStep::Cancel)
                }
                KeyCode::Enter => Ok(SecretKeyStep::Submit),
                KeyCode::Backspace => {
                    if buf.pop().is_some() {
                        Ok(SecretKeyStep::Backspaced(buf.is_empty()))
                    } else {
                        Ok(SecretKeyStep::NoOp)
                    }
                }
                KeyCode::Char('\r') | KeyCode::Char('\n') => Ok(SecretKeyStep::Submit),
                KeyCode::Char(ch) if !ch.is_control() => {
                    if buf.len().saturating_add(ch.len_utf8()) > max_bytes {
                        buf.zeroize();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("secret input exceeds {max_bytes}-byte limit"),
                        ));
                    }
                    buf.push(ch);
                    Ok(SecretKeyStep::Inserted(1))
                }
                _ => Ok(SecretKeyStep::NoOp),
            }
        }
        Event::Paste(mut pasted) => {
            let (line, saw_newline) = match pasted.find(['\r', '\n']) {
                Some(idx) => {
                    let after = &pasted[idx..];
                    if after
                        .chars()
                        .any(|ch| !matches!(ch, '\r' | '\n' | ' ' | '\t'))
                    {
                        pasted.zeroize();
                        buf.zeroize();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "multi-line paste is not allowed; paste a single line",
                        ));
                    }
                    (&pasted[..idx], true)
                }
                None => (pasted.as_str(), false),
            };
            if buf.len().saturating_add(line.len()) > max_bytes {
                pasted.zeroize();
                buf.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("secret input exceeds {max_bytes}-byte limit"),
                ));
            }
            let char_count = line.chars().count();
            buf.push_str(line);
            pasted.zeroize();
            if saw_newline {
                if char_count > 0 {
                    Ok(SecretKeyStep::InsertedAndSubmit(char_count))
                } else {
                    Ok(SecretKeyStep::Submit)
                }
            } else if char_count > 0 {
                Ok(SecretKeyStep::Inserted(char_count))
            } else {
                Ok(SecretKeyStep::NoOp)
            }
        }
        _ => Ok(SecretKeyStep::NoOp),
    }
}

fn write_mask_stars<W: Write>(sink: &mut W, mut count: usize) {
    const STARS: [u8; 64] = [b'*'; 64];
    while count > 0 {
        let chunk = count.min(STARS.len());
        let _ = sink.write_all(&STARS[..chunk]);
        count -= chunk;
    }
    let _ = sink.flush();
}

fn erase_fixed_pulse<W: Write>(sink: &mut W, shown: &mut bool) {
    if *shown {
        let _ = sink.write_all(PULSE_ERASE);
        let _ = sink.flush();
        *shown = false;
    }
}

fn advance_fixed_pulse<W: Write>(sink: &mut W, shown: &mut bool, tick: &mut usize) {
    *tick = (*tick + 1) % PULSE_FRAMES.len();
    if *shown {
        let _ = sink.write_all(PULSE_BACKSPACE);
    } else {
        *shown = true;
    }
    let _ = sink.write_all(PULSE_FRAMES[*tick].as_bytes());
    let _ = sink.flush();
}

/// Drives a cancellable terminal-event loop reading one secret line into a
/// [`Zeroizing<String>`], bounded strictly to `max_bytes` without truncation, emitting masked
/// feedback to `sink` per [`SecretFeedbackMode`].
///
/// When `trim_whitespace` is `false` (used for owner passwords), leading and trailing spaces
/// are preserved verbatim so interactive prompts match `--password-file` byte-for-byte.
pub fn read_line_from_event_source<P, R, W>(
    max_bytes: u64,
    trim_whitespace: bool,
    feedback: SecretFeedbackMode,
    sink: &mut W,
    cancel: &AtomicBool,
    mut poll_fn: P,
    mut read_fn: R,
) -> io::Result<Option<Zeroizing<String>>>
where
    P: FnMut() -> io::Result<bool>,
    R: FnMut() -> io::Result<Event>,
    W: Write,
{
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut buf = Zeroizing::new(String::new());
    let mut shown = false;
    let mut tick: usize = PULSE_FRAMES.len() - 1;

    loop {
        if cancel.load(Ordering::Acquire) {
            if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                erase_fixed_pulse(sink, &mut shown);
            }
            buf.zeroize();
            return Ok(None);
        }
        let ready = match poll_fn() {
            Ok(ready) => ready,
            Err(err) => {
                if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                    erase_fixed_pulse(sink, &mut shown);
                }
                buf.zeroize();
                return Err(err);
            }
        };
        if !ready {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                erase_fixed_pulse(sink, &mut shown);
            }
            buf.zeroize();
            return Ok(None);
        }
        let event = match read_fn() {
            Ok(ev) => ev,
            Err(err) => {
                if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                    erase_fixed_pulse(sink, &mut shown);
                }
                buf.zeroize();
                return Err(err);
            }
        };
        let step = match apply_secret_key_event(&mut buf, event, cap) {
            Ok(step) => step,
            Err(err) => {
                if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                    erase_fixed_pulse(sink, &mut shown);
                }
                buf.zeroize();
                return Err(err);
            }
        };
        match step {
            SecretKeyStep::NoOp => {}
            SecretKeyStep::Inserted(n) => match feedback {
                SecretFeedbackMode::None => {}
                SecretFeedbackMode::MaskStars => write_mask_stars(sink, n),
                SecretFeedbackMode::FixedPulse => {
                    if n > 0 {
                        advance_fixed_pulse(sink, &mut shown, &mut tick);
                    }
                }
            },
            SecretKeyStep::Backspaced(became_empty) => match feedback {
                SecretFeedbackMode::None => {}
                SecretFeedbackMode::MaskStars => {
                    let _ = sink.write_all(b"\x08 \x08");
                    let _ = sink.flush();
                }
                SecretFeedbackMode::FixedPulse => {
                    if became_empty {
                        erase_fixed_pulse(sink, &mut shown);
                        tick = PULSE_FRAMES.len() - 1;
                    } else {
                        advance_fixed_pulse(sink, &mut shown, &mut tick);
                    }
                }
            },
            SecretKeyStep::InsertedAndSubmit(n) => {
                match feedback {
                    SecretFeedbackMode::None => {}
                    SecretFeedbackMode::MaskStars => write_mask_stars(sink, n),
                    SecretFeedbackMode::FixedPulse => erase_fixed_pulse(sink, &mut shown),
                }
                if trim_whitespace {
                    let trimmed = Zeroizing::new(buf.trim().to_owned());
                    buf.zeroize();
                    return Ok(Some(trimmed));
                }
                return Ok(Some(buf));
            }
            SecretKeyStep::Submit => {
                if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                    erase_fixed_pulse(sink, &mut shown);
                }
                if trim_whitespace {
                    let trimmed = Zeroizing::new(buf.trim().to_owned());
                    buf.zeroize();
                    return Ok(Some(trimmed));
                }
                return Ok(Some(buf));
            }
            SecretKeyStep::Cancel => {
                if matches!(feedback, SecretFeedbackMode::FixedPulse) {
                    erase_fixed_pulse(sink, &mut shown);
                }
                buf.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "canceled by interrupt",
                ));
            }
        }
    }
}

/// Pure-Rust RAII guard enabling `crossterm` raw mode (plus bracketed paste on non-Windows TTY
/// stderr) and unconditionally restoring terminal state on [`Drop`].
///
/// Always fails closed if stdin is not an interactive terminal or raw mode cannot be entered.
#[derive(Debug)]
pub(crate) struct CrosstermRawModeGuard {
    #[cfg(not(windows))]
    bracketed_paste_enabled: bool,
}

impl CrosstermRawModeGuard {
    pub(crate) fn enter_with_fallback(fallback_hint: &str) -> anyhow::Result<Self> {
        ensure_tty_for_secret_prompt(io::stdin().is_terminal(), fallback_hint)?;
        crossterm::terminal::enable_raw_mode().map_err(|err| {
            anyhow::anyhow!("failed to disable terminal echo ({err}); {fallback_hint}")
        })?;
        #[cfg(not(windows))]
        let bracketed_paste_enabled = if io::stderr().is_terminal() {
            crossterm::execute!(io::stderr(), crossterm::event::EnableBracketedPaste).is_ok()
        } else {
            false
        };
        Ok(Self {
            #[cfg(not(windows))]
            bracketed_paste_enabled,
        })
    }
}

impl Drop for CrosstermRawModeGuard {
    fn drop(&mut self) {
        #[cfg(not(windows))]
        if self.bracketed_paste_enabled {
            let _ = crossterm::execute!(io::stderr(), crossterm::event::DisableBracketedPaste);
        }
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// RAII guard combining an event-loop cancellation flag with [`CrosstermRawModeGuard`], setting
/// `cancel = true` BEFORE restoring terminal raw mode on [`Drop`].
#[derive(Debug)]
pub(crate) struct CancelAndRestoreGuard {
    cancel: Arc<AtomicBool>,
    _raw_mode: CrosstermRawModeGuard,
}

impl CancelAndRestoreGuard {
    pub(crate) fn new(cancel: Arc<AtomicBool>, raw_mode: CrosstermRawModeGuard) -> Self {
        Self {
            cancel,
            _raw_mode: raw_mode,
        }
    }
}

impl Drop for CancelAndRestoreGuard {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
    }
}

/// Cross-platform pure-Rust owner-password prompt using `crossterm` raw mode with a fixed-width,
/// non-length-leaking pulsing activity indicator (`[•  ]` / `[ • ]` / `[  •]`) when stderr is a
/// TTY and zero echo otherwise (zero `.trim()` — preserves leading and trailing spaces verbatim).
///
/// Fails closed if `hogman vt100` is active (must use the in-TUI unlock modal instead) or if
/// stdin is not an interactive terminal.
pub fn read_password_no_echo(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if crate::is_tui_active() {
        bail!(
            "cannot prompt for owner password on stdin while hogman vt100 is active; press U in the console to unlock"
        );
    }
    if !io::stdin().is_terminal() {
        bail!(
            "owner password prompt requires an interactive terminal; pass --password-file <path|-> instead"
        );
    }
    let guard =
        CrosstermRawModeGuard::enter_with_fallback("pass --password-file <path|-> instead")?;
    let feedback = if io::stderr().is_terminal() {
        SecretFeedbackMode::FixedPulse
    } else {
        SecretFeedbackMode::None
    };
    {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
    }

    let never_cancel = AtomicBool::new(false);
    let mut stderr = io::stderr();
    let res = read_line_from_event_source(
        crate::client_state::MAX_OWNER_PASSWORD_BYTES as u64,
        false,
        feedback,
        &mut stderr,
        &never_cancel,
        || Ok(true),
        crossterm::event::read,
    );
    drop(guard);
    let _ = writeln!(io::stderr());
    match res {
        Ok(Some(pw)) => Ok(pw),
        Ok(None) => bail!("canceled by interrupt"),
        Err(err) => Err(err.into()),
    }
}

/// Synchronously reads a single bounded, trimmed structured secret line (e.g. `hgd1.` door key)
/// under [`CrosstermRawModeGuard`], displaying `*` per character when stderr is a TTY and zero
/// echo otherwise.
pub fn read_structured_secret_line_masked_sync(
    fallback_hint: &str,
) -> io::Result<Zeroizing<String>> {
    let guard =
        CrosstermRawModeGuard::enter_with_fallback(fallback_hint).map_err(io::Error::other)?;
    let feedback = if io::stderr().is_terminal() {
        SecretFeedbackMode::MaskStars
    } else {
        SecretFeedbackMode::None
    };
    let never_cancel = AtomicBool::new(false);
    let mut stderr = io::stderr();
    let res = read_line_from_event_source(
        MAX_SECRET_LINE_BYTES,
        true,
        feedback,
        &mut stderr,
        &never_cancel,
        || Ok(true),
        crossterm::event::read,
    );
    drop(guard);
    let _ = writeln!(io::stderr());
    match res {
        Ok(Some(secret)) => Ok(secret),
        Ok(None) => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "canceled by interrupt",
        )),
        Err(err) => Err(err),
    }
}

/// Prompts `prompt` on stderr under [`CrosstermRawModeGuard`], reads one trimmed structured secret
/// line (claim code, 24-word recovery phrase) into a bounded [`Zeroizing`] buffer
/// (`<= MAX_SECRET_LINE_BYTES`) with `*` feedback when stderr is a TTY (zero echo otherwise), and
/// handles `Ctrl-C`, `Esc`, and external future cancellation cleanly on all platforms so raw mode
/// and bracketed paste are unconditionally restored before printing `\n`.
///
/// Fails closed if stdin is not an interactive terminal, raw mode cannot be entered, or the
/// entered line exceeds [`MAX_SECRET_LINE_BYTES`].
pub async fn read_structured_secret_line_masked(
    prompt: &str,
    fallback_hint: &str,
) -> anyhow::Result<Zeroizing<String>> {
    // Fail closed BEFORE printing the interactive prompt if raw mode cannot be entered.
    let raw_mode = CrosstermRawModeGuard::enter_with_fallback(fallback_hint)?;
    let feedback = if io::stderr().is_terminal() {
        SecretFeedbackMode::MaskStars
    } else {
        SecretFeedbackMode::None
    };
    {
        let mut stderr = io::stderr().lock();
        write!(stderr, "{prompt}")?;
        stderr.flush()?;
    }

    let (tx, rx) = tokio::sync::oneshot::channel::<io::Result<Zeroizing<String>>>();
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_thread = Arc::clone(&cancel);
    let guard = CancelAndRestoreGuard::new(cancel, raw_mode);

    std::thread::Builder::new()
        .name("hogman-secret-stdin".to_owned())
        .spawn(move || {
            let mut stderr = io::stderr();
            let res = read_line_from_event_source(
                MAX_SECRET_LINE_BYTES,
                true,
                feedback,
                &mut stderr,
                &cancel_thread,
                || crossterm::event::poll(Duration::from_millis(50)),
                crossterm::event::read,
            )
            .and_then(|opt| {
                opt.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Interrupted, "canceled by interrupt")
                })
            });
            let _ = tx.send(res);
        })
        .map_err(|err| anyhow::anyhow!("failed spawning stdin reader thread: {err}"))?;

    let outcome = read_secret_with_guard_and_cancel(guard, rx, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    // `guard` (and its `CrosstermRawModeGuard`) has already dropped inside
    // `read_secret_with_guard_and_cancel`, so `ONLCR` is restored before `\n`.
    let _ = writeln!(io::stderr());
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Cursor;

    #[test]
    fn read_bounded_secret_line_accepts_within_cap_and_rejects_oversized_without_truncation() {
        let exact = "A".repeat(MAX_SECRET_LINE_BYTES as usize);
        let read_exact =
            read_bounded_secret_line(Cursor::new(exact.as_bytes()), MAX_SECRET_LINE_BYTES)
                .expect("exact cap without trailing newline must succeed");
        assert_eq!(read_exact.as_str(), exact);

        let normal = b"  PIG-AAAA-BBBB\r\nsecond-line-ignored\n";
        let read_normal =
            read_bounded_secret_line(Cursor::new(normal.as_slice()), MAX_SECRET_LINE_BYTES)
                .expect("normal secret line succeeds");
        assert_eq!(read_normal.as_str(), "PIG-AAAA-BBBB");

        let oversized = format!("{}\n", "B".repeat(MAX_SECRET_LINE_BYTES as usize));
        let err =
            read_bounded_secret_line(Cursor::new(oversized.as_bytes()), MAX_SECRET_LINE_BYTES)
                .expect_err("line exceeding MAX_SECRET_LINE_BYTES must fail without truncating");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("exceeds"));

        let huge_no_nl = "C".repeat(MAX_SECRET_LINE_BYTES as usize + 512);
        let err2 =
            read_bounded_secret_line(Cursor::new(huge_no_nl.as_bytes()), MAX_SECRET_LINE_BYTES)
                .expect_err("unterminated line exceeding cap must fail without truncating");
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn secret_event_reader_handles_press_only_backspace_enter_altgr_paste_ctrl_c_esc_and_cap() {
        use crossterm::event::KeyEvent;

        let press = |code: KeyCode, mods: KeyModifiers| -> Event {
            Event::Key(KeyEvent::new_with_kind(code, mods, KeyEventKind::Press))
        };
        let release = |code: KeyCode| -> Event {
            Event::Key(KeyEvent::new_with_kind(
                code,
                KeyModifiers::NONE,
                KeyEventKind::Release,
            ))
        };

        // 1. Press-only filtering (Windows Release events ignored), Backspace (including no-op at
        //    empty), AltGr, Ctrl-V ignored, MaskStars feedback, and Enter submission with trimming.
        let mut events = VecDeque::from([
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Char(' '), KeyModifiers::NONE),
            press(KeyCode::Char('P'), KeyModifiers::SHIFT),
            release(KeyCode::Char('P')),
            press(KeyCode::Char('I'), KeyModifiers::SHIFT),
            press(KeyCode::Char('X'), KeyModifiers::SHIFT),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Char('G'), KeyModifiers::SHIFT),
            press(KeyCode::Char('v'), KeyModifiers::CONTROL),
            press(
                KeyCode::Char('-'),
                KeyModifiers::CONTROL | KeyModifiers::ALT,
            ),
            press(KeyCode::Char('1'), KeyModifiers::NONE),
            press(KeyCode::Enter, KeyModifiers::NONE),
        ]);
        let cancel = AtomicBool::new(false);
        let mut sink = Vec::new();
        let got = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink,
            &cancel,
            || Ok(true),
            || Ok(events.pop_front().expect("event")),
        )
        .expect("event read succeeds")
        .expect("not cancelled");
        assert_eq!(got.as_str(), "PIG-1");
        assert_eq!(sink, b"****\x08 \x08***");
        assert!(!String::from_utf8_lossy(&sink).contains('P'));

        // 2. Ctrl-C aborts cleanly with Interrupted.
        let mut ctrl_c_events = VecDeque::from([
            press(KeyCode::Char('A'), KeyModifiers::SHIFT),
            press(KeyCode::Char('c'), KeyModifiers::CONTROL),
        ]);
        let mut sink_ctrl_c = Vec::new();
        let err = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink_ctrl_c,
            &cancel,
            || Ok(true),
            || Ok(ctrl_c_events.pop_front().expect("event")),
        )
        .expect_err("Ctrl-C must abort");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert_eq!(sink_ctrl_c, b"*");

        // 3. Esc aborts cleanly with Interrupted and zeroizes buffer.
        let mut esc_buf = Zeroizing::new("secret".to_owned());
        let esc_step = apply_secret_key_event(
            &mut esc_buf,
            press(KeyCode::Esc, KeyModifiers::NONE),
            64,
        )
        .expect("Esc returns Cancel");
        assert_eq!(esc_step, SecretKeyStep::Cancel);
        assert!(esc_buf.is_empty(), "Esc must zeroize secret buffer");

        let mut esc_events = VecDeque::from([
            press(KeyCode::Char('S'), KeyModifiers::SHIFT),
            press(KeyCode::Esc, KeyModifiers::NONE),
        ]);
        let mut sink_esc = Vec::new();
        let err_esc = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink_esc,
            &cancel,
            || Ok(true),
            || Ok(esc_events.pop_front().expect("event")),
        )
        .expect_err("Esc must abort");
        assert_eq!(err_esc.kind(), io::ErrorKind::Interrupted);

        // 4. Oversized input fails closed without silent truncation.
        let mut over_events = VecDeque::from([
            press(KeyCode::Char('a'), KeyModifiers::NONE),
            press(KeyCode::Char('b'), KeyModifiers::NONE),
            press(KeyCode::Char('c'), KeyModifiers::NONE),
            press(KeyCode::Char('d'), KeyModifiers::NONE),
        ]);
        let mut sink_over = Vec::new();
        let err = read_line_from_event_source(
            3,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink_over,
            &cancel,
            || Ok(true),
            || Ok(over_events.pop_front().expect("event")),
        )
        .expect_err("oversized input must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(sink_over, b"***");

        // 5. Event::Paste with trailing newline + whitespace submits cleanly and emits exact star count.
        let mut paste_events = VecDeque::from([
            Event::Paste("PIG-".to_owned()),
            Event::Paste("AAAA-BBBB\r\n".to_owned()),
        ]);
        let mut sink_paste = Vec::new();
        let pasted = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink_paste,
            &cancel,
            || Ok(true),
            || Ok(paste_events.pop_front().expect("event")),
        )
        .expect("single-line paste with trailing CRLF succeeds")
        .expect("not cancelled");
        assert_eq!(pasted.as_str(), "PIG-AAAA-BBBB");
        assert_eq!(sink_paste, vec![b'*'; "PIG-AAAA-BBBB".len()]);

        // 6. SecretFeedbackMode::None writes zero bytes across typing, backspace, paste, submit.
        let mut none_events = VecDeque::from([
            press(KeyCode::Char('x'), KeyModifiers::NONE),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            Event::Paste("PIG-1111-2222\n".to_owned()),
        ]);
        let mut sink_none = Vec::new();
        let got_none = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::None,
            &mut sink_none,
            &cancel,
            || Ok(true),
            || Ok(none_events.pop_front().expect("event")),
        )
        .expect("none-feedback read succeeds")
        .expect("not cancelled");
        assert_eq!(got_none.as_str(), "PIG-1111-2222");
        assert!(sink_none.is_empty(), "non-TTY feedback mode must emit 0 bytes");

        // 7. External cancel checked AFTER poll_fn prevents stealing a pending keystroke!
        let cancel_late = AtomicBool::new(false);
        let mut read_called = false;
        let mut sink_late = Vec::new();
        let res = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            true,
            SecretFeedbackMode::MaskStars,
            &mut sink_late,
            &cancel_late,
            || {
                cancel_late.store(true, Ordering::Release);
                Ok(true)
            },
            || {
                read_called = true;
                Ok(press(KeyCode::Char('m'), KeyModifiers::NONE))
            },
        )
        .expect("cancel returns Ok(None)");
        assert!(res.is_none());
        assert!(
            !read_called,
            "read_fn must never be invoked once cancel flag is set"
        );
        assert!(sink_late.is_empty());
    }

    #[test]
    fn secret_event_reader_fixed_pulse_hides_length_and_erases_residue_on_all_exits() {
        use crossterm::event::KeyEvent;

        let press = |code: KeyCode, mods: KeyModifiers| -> Event {
            Event::Key(KeyEvent::new_with_kind(code, mods, KeyEventKind::Press))
        };
        let cancel = AtomicBool::new(false);

        let render_terminal_line = |raw: &[u8]| -> (String, usize) {
            let s = std::str::from_utf8(raw).expect("valid utf-8 feedback");
            let mut cells: Vec<char> = Vec::new();
            let mut col = 0usize;
            for ch in s.chars() {
                if ch == '\x08' {
                    col = col.saturating_sub(1);
                } else {
                    if col < cells.len() {
                        cells[col] = ch;
                    } else {
                        cells.push(ch);
                    }
                    col += 1;
                }
            }
            let text: String = cells.into_iter().collect();
            (text, col)
        };

        let mut events = VecDeque::from([
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Char(' '), KeyModifiers::NONE),
            press(KeyCode::Char('a'), KeyModifiers::NONE),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Char(' '), KeyModifiers::NONE),
            press(KeyCode::Char('p'), KeyModifiers::NONE),
            press(KeyCode::Char('w'), KeyModifiers::NONE),
            press(KeyCode::Char(' '), KeyModifiers::NONE),
            press(KeyCode::Enter, KeyModifiers::NONE),
        ]);
        let mut sink = Vec::new();
        let pw = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            false,
            SecretFeedbackMode::FixedPulse,
            &mut sink,
            &cancel,
            || Ok(true),
            || Ok(events.pop_front().expect("event")),
        )
        .expect("password read succeeds")
        .expect("not cancelled");
        assert_eq!(pw.as_str(), " pw ");
        let raw_str = std::str::from_utf8(&sink).unwrap();
        assert!(raw_str.contains("[•  ]"));
        assert!(raw_str.contains("[ • ]"));
        assert!(raw_str.contains("[  •]"));
        assert!(!raw_str.contains('p') && !raw_str.contains('w'));
        assert!(sink.ends_with(PULSE_ERASE));
        let (final_line, final_col) = render_terminal_line(&sink);
        assert_eq!(
            final_line.trim(),
            "",
            "submit must leave zero visible pulse residue"
        );
        assert_eq!(final_col, 0, "cursor must return to column 0 after erase");

        let mut esc_events = VecDeque::from([
            press(KeyCode::Char('x'), KeyModifiers::NONE),
            press(KeyCode::Esc, KeyModifiers::NONE),
        ]);
        let mut sink_esc = Vec::new();
        let err = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            false,
            SecretFeedbackMode::FixedPulse,
            &mut sink_esc,
            &cancel,
            || Ok(true),
            || Ok(esc_events.pop_front().expect("event")),
        )
        .expect_err("Esc must cancel");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(sink_esc.ends_with(PULSE_ERASE));
        let (esc_line, esc_col) = render_terminal_line(&sink_esc);
        assert_eq!(esc_line.trim(), "");
        assert_eq!(esc_col, 0);

        let mut over_events = VecDeque::from([
            press(KeyCode::Char('1'), KeyModifiers::NONE),
            press(KeyCode::Char('2'), KeyModifiers::NONE),
            press(KeyCode::Char('3'), KeyModifiers::NONE),
        ]);
        let mut sink_over = Vec::new();
        let err_over = read_line_from_event_source(
            2,
            false,
            SecretFeedbackMode::FixedPulse,
            &mut sink_over,
            &cancel,
            || Ok(true),
            || Ok(over_events.pop_front().expect("event")),
        )
        .expect_err("oversize must fail closed");
        assert_eq!(err_over.kind(), io::ErrorKind::InvalidData);
        assert!(sink_over.ends_with(PULSE_ERASE));
        let (over_line, over_col) = render_terminal_line(&sink_over);
        assert_eq!(over_line.trim(), "");
        assert_eq!(over_col, 0);

        let mut paste_events = VecDeque::from([
            Event::Paste("super-long-passphrase-that-must-not-leak-length".to_owned()),
            press(KeyCode::Enter, KeyModifiers::NONE),
        ]);
        let mut sink_paste = Vec::new();
        let pasted_pw = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            false,
            SecretFeedbackMode::FixedPulse,
            &mut sink_paste,
            &cancel,
            || Ok(true),
            || Ok(paste_events.pop_front().expect("event")),
        )
        .expect("paste password succeeds")
        .expect("not cancelled");
        assert_eq!(
            pasted_pw.as_str(),
            "super-long-passphrase-that-must-not-leak-length"
        );
        let expected_paste_feedback = [PULSE_FRAMES[0].as_bytes(), PULSE_ERASE].concat();
        assert_eq!(sink_paste, expected_paste_feedback);
    }

    #[test]
    fn secret_paste_rejects_multiline_fail_closed_and_accepts_trailing_whitespace_newline() {
        use crossterm::event::KeyEvent;

        let press = |code: KeyCode, mods: KeyModifiers| -> Event {
            Event::Key(KeyEvent::new_with_kind(code, mods, KeyEventKind::Press))
        };
        let cancel = AtomicBool::new(false);

        for bad in [
            "secret-line-1\nsecret-line-2",
            "secret-line-1\r\nsecret-line-2",
            "secret-line-1\rsecret-line-2",
            "\nsecret-line-2",
            "secret-line-1\n  secret-line-2",
        ] {
            let mut buf = Zeroizing::new("prior-secret-prefix".to_owned());
            let err = apply_secret_key_event(&mut buf, Event::Paste(bad.to_owned()), 1024)
                .expect_err("multi-line paste must fail closed");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            let msg = err.to_string();
            assert!(
                msg.contains("multi-line paste"),
                "unexpected error message for {bad:?}: {msg}"
            );
            assert!(!msg.contains("secret-line-1"));
            assert!(!msg.contains("secret-line-2"));
            assert!(!msg.contains("prior-secret-prefix"));
            assert!(
                buf.is_empty(),
                "multi-line paste rejection must zeroize buffer for {bad:?}"
            );
        }

        let mut events = VecDeque::from([
            press(KeyCode::Char('a'), KeyModifiers::NONE),
            Event::Paste("secret-line-1\nsecret-line-2".to_owned()),
        ]);
        let mut sink = Vec::new();
        let err = read_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            false,
            SecretFeedbackMode::FixedPulse,
            &mut sink,
            &cancel,
            || Ok(true),
            || Ok(events.pop_front().expect("event")),
        )
        .expect_err("multi-line paste must fail closed in FixedPulse mode");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let msg = err.to_string();
        assert!(msg.contains("multi-line paste"), "unexpected err: {msg}");
        assert!(!msg.contains("secret-line-1"));
        assert!(!msg.contains("secret-line-2"));
        assert!(
            sink.ends_with(PULSE_ERASE),
            "FixedPulse indicator must be cleanly erased on multi-line paste error"
        );

        for (input, trim, expected) in [
            ("secret-line-1\r\n", true, "secret-line-1"),
            ("secret-line-1\n  ", true, "secret-line-1"),
            ("secret-line-1\r\n\t ", false, "secret-line-1"),
            ("  keep-spaces  \r\n", false, "  keep-spaces  "),
            ("  keep-spaces  \n  ", false, "  keep-spaces  "),
        ] {
            let mut ok_events = VecDeque::from([Event::Paste(input.to_owned())]);
            let mut ok_sink = Vec::new();
            let got = read_line_from_event_source(
                MAX_SECRET_LINE_BYTES,
                trim,
                SecretFeedbackMode::FixedPulse,
                &mut ok_sink,
                &cancel,
                || Ok(true),
                || Ok(ok_events.pop_front().expect("event")),
            )
            .expect("single-line paste with trailing whitespace after newline must succeed")
            .expect("not cancelled");
            assert_eq!(got.as_str(), expected, "input={input:?}, trim={trim}");
        }
    }

    #[tokio::test]
    async fn cancellable_event_paste_callback_win_preserves_subsequent_prompt_input() {
        use crossterm::event::KeyEvent;
        use tokio::sync::oneshot;

        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let remaining = Arc::new(std::sync::Mutex::new(VecDeque::from([Event::Key(
            KeyEvent::new_with_kind(KeyCode::Char('m'), KeyModifiers::NONE, KeyEventKind::Press),
        )])));

        let (tx, rx) = oneshot::channel::<&'static str>();
        let _ = tx.send("callback-won");

        let cancel_worker = Arc::clone(&cancel);
        let remaining_worker = Arc::clone(&remaining);
        let winner = {
            let cancel_guard = CancelOnDrop(Arc::clone(&cancel));
            let mut reader = tokio::task::spawn_blocking(move || {
                let mut sink = Vec::new();
                read_line_from_event_source(
                    MAX_SECRET_LINE_BYTES,
                    true,
                    SecretFeedbackMode::MaskStars,
                    &mut sink,
                    &cancel_worker,
                    || {
                        std::thread::sleep(Duration::from_millis(20));
                        Ok(false)
                    },
                    || Ok(remaining_worker.lock().unwrap().pop_front().expect("event")),
                )
            });
            let w = tokio::select! {
                res = rx => res.unwrap(),
                _ = &mut reader => "stdin-won",
            };
            drop(cancel_guard);
            let _ = reader.await;
            w
        };
        assert_eq!(winner, "callback-won");
        assert!(cancel.load(Ordering::Acquire));
        assert_eq!(
            remaining.lock().unwrap().len(),
            1,
            "subsequent prompt keystroke must remain unconsumed after callback win"
        );
    }

    #[tokio::test]
    async fn terminal_raw_mode_guard_fails_closed_non_tty_and_restores_guard_on_cancel() {
        use crossterm::event::KeyEvent;

        let err = ensure_tty_for_secret_prompt(false, "pass the door key via --stdin instead")
            .expect_err("non-TTY stdin must fail closed");
        assert!(
            err.to_string().contains("--stdin"),
            "expected actionable --stdin error, got: {err}"
        );
        ensure_tty_for_secret_prompt(true, "unused")
            .expect("TTY stdin gate must allow entering raw mode");

        struct TrackingCancelGuard {
            cancel: Arc<AtomicBool>,
            restored: Arc<AtomicBool>,
        }
        impl Drop for TrackingCancelGuard {
            fn drop(&mut self) {
                self.cancel.store(true, Ordering::Release);
                self.restored.store(true, Ordering::SeqCst);
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let restored = Arc::new(AtomicBool::new(false));
        let cancel_worker = Arc::clone(&cancel);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let worker = std::thread::spawn(move || {
            let mut sink = Vec::new();
            let res = read_line_from_event_source(
                MAX_SECRET_LINE_BYTES,
                true,
                SecretFeedbackMode::MaskStars,
                &mut sink,
                &cancel_worker,
                || {
                    std::thread::sleep(Duration::from_millis(5));
                    Ok(false)
                },
                || {
                    Ok(Event::Key(KeyEvent::new_with_kind(
                        KeyCode::Char('x'),
                        KeyModifiers::NONE,
                        KeyEventKind::Press,
                    )))
                },
            )
            .and_then(|opt| {
                opt.ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "canceled"))
            });
            let _ = tx.send(res);
        });

        let err = read_secret_with_guard_and_cancel(
            TrackingCancelGuard {
                cancel: Arc::clone(&cancel),
                restored: Arc::clone(&restored),
            },
            rx,
            std::future::ready(()),
        )
        .await
        .expect_err("interrupt cancellation must return error");
        assert!(err.to_string().contains("canceled"));
        assert!(
            restored.load(Ordering::SeqCst),
            "raw-mode guard Drop MUST run on Ctrl-C interrupt before returning"
        );
        assert!(
            cancel.load(Ordering::Acquire),
            "cancel flag MUST be set so background event source stops without reading stdin"
        );
        worker.join().expect("event-source worker exits cleanly");
    }
}
