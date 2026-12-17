//! Interactive terminal confirmation gate for high-privilege Owner mutations
//! triggered via the Local Admin UI (`POST /api/owner/mutate` and
//! `POST /api/actions/subpen/create`).
//!
//! Security contracts:
//! - Checks `std::io::stdin().is_terminal()` up front and immediately fails closed
//!   if stdin is non-interactive (redirected, daemonized, or CI).
//! - Serializes concurrent prompts behind a `tokio::sync::Mutex<()>` so overlapping
//!   HTTP requests never interleave stderr prompts.
//! - Bounds each prompt to a 30-second timeout and approves strictly on exact
//!   `line.trim() == "SERVER"` for server approvals (`ApproveDevice` with
//!   `requires_server_confirm = true`) or `line.trim() == "yes"` for all other
//!   mutations, denying all other inputs, EOF, errors, or timeouts.
//! - Uses a single reusable OS stdin reader thread + bounded channel so a timed-out
//!   prompt never deadlocks subsequent prompts on `stdin.lock()` or hangs Tokio
//!   runtime shutdown.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};

use super::{ConfirmFuture, OwnerConfirmDecision, OwnerConfirmGate, OwnerMutationRequest};

/// Default timeout waiting for interactive terminal confirmation (30 seconds).
pub const DEFAULT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum display length for any single untrusted field rendered in a terminal
/// confirmation prompt.
const MAX_TERMINAL_FIELD_LEN: usize = 256;

/// Denial message returned immediately when stdin is not an interactive terminal.
pub const NON_INTERACTIVE_DENIAL_MSG: &str =
    "non-interactive stdin; run owner mutation from CLI with --confirm";

/// Denial message returned when any confirmation prompt field exceeds [`MAX_TERMINAL_FIELD_LEN`].
pub const OVER_LENGTH_FIELD_DENIAL_MSG: &str =
    "confirmation prompt field exceeds maximum display length";

/// Sanitizes an untrusted string for safe single-line terminal display.
///
/// Escapes every character outside printable ASCII (`0x20..=0x7E`) — including
/// ESC (`\x1b`), CSI/OSC escapes, `\r`, `\n`, `\t`, C0/C1 controls, and Unicode
/// BiDi overrides — and fails closed (returning `Err` instead of truncating with
/// `"..."`) if the raw character count or escaped display length exceeds `max_len`.
/// Never alters underlying request/cryptographic payloads; applies strictly to
/// terminal display output.
pub(crate) fn sanitize_terminal_field(raw: &str, max_len: usize) -> Result<String, String> {
    if raw.chars().count() > max_len {
        return Err(OVER_LENGTH_FIELD_DENIAL_MSG.to_owned());
    }
    let mut out = String::with_capacity(raw.len().min(max_len));

    for ch in raw.chars() {
        if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u32)) {
            if out.len() + 1 > max_len {
                return Err(OVER_LENGTH_FIELD_DENIAL_MSG.to_owned());
            }
            out.push(ch);
        } else {
            let mut esc = String::new();
            let piece: &str = match ch {
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                c if (c as u32) <= 0xFF => {
                    let _ = fmt::write(&mut esc, format_args!("\\x{:02x}", c as u32));
                    &esc
                }
                c => {
                    let _ = fmt::write(&mut esc, format_args!("\\u{{{:x}}}", c as u32));
                    &esc
                }
            };
            if out.len() + piece.len() > max_len {
                return Err(OVER_LENGTH_FIELD_DENIAL_MSG.to_owned());
            }
            out.push_str(piece);
        }
    }

    debug_assert!(out.len() <= max_len);
    debug_assert!(out.bytes().all(|b| (0x20..=0x7E).contains(&b)));
    Ok(out)
}

type LineResult = io::Result<Option<String>>;

struct StdinReaderState {
    rx: Option<mpsc::Receiver<LineResult>>,
}

/// Returns the exact confirmation token required from the operator for `request`.
fn expected_confirmation_token(request: &OwnerMutationRequest) -> &'static str {
    if request.kind == super::OwnerMutationKind::ApproveDevice && request.requires_server_confirm {
        "SERVER"
    } else {
        "yes"
    }
}

/// Interactive terminal [`OwnerConfirmGate`] prompting the operator on `stderr`
/// and reading an explicit `"SERVER"` (for server approvals) or `"yes"` confirmation line from `stdin`.
pub struct TerminalOwnerConfirmGate {
    prompt_lock: Mutex<StdinReaderState>,
    timeout: Duration,
    interactive_override: Option<bool>,
}

impl fmt::Debug for TerminalOwnerConfirmGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalOwnerConfirmGate")
            .field("timeout", &self.timeout)
            .field("interactive_override", &self.interactive_override)
            .finish()
    }
}

impl Default for TerminalOwnerConfirmGate {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalOwnerConfirmGate {
    /// Creates a terminal confirmation gate with the default 30-second prompt timeout.
    pub fn new() -> Self {
        Self::with_timeout(DEFAULT_CONFIRM_TIMEOUT)
    }

    /// Creates a terminal confirmation gate with a custom prompt timeout.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            prompt_lock: Mutex::new(StdinReaderState { rx: None }),
            timeout,
            interactive_override: None,
        }
    }

    /// Overrides TTY detection (`std::io::stdin().is_terminal()`) for deterministic tests.
    pub fn with_interactive_override(mut self, interactive: bool) -> Self {
        self.interactive_override = Some(interactive);
        self
    }

    fn is_interactive(&self) -> bool {
        self.interactive_override
            .unwrap_or_else(|| io::stdin().is_terminal())
    }

    fn format_prompt(request: &OwnerMutationRequest, writer: &mut impl Write) -> Result<(), String> {
        let pen_slug = sanitize_terminal_field(&request.pen_slug, MAX_TERMINAL_FIELD_LEN)?;
        let target = sanitize_terminal_field(&request.target, MAX_TERMINAL_FIELD_LEN)?;
        let summary = sanitize_terminal_field(&request.summary, MAX_TERMINAL_FIELD_LEN)?;

        let mut sanitized_reactivated = Vec::with_capacity(request.reactivated_devices.len());
        for dev in &request.reactivated_devices {
            let pk_hex =
                sanitize_terminal_field(&dev.device_pubkey.to_hex(), MAX_TERMINAL_FIELD_LEN)?;
            let handle = dev
                .handle
                .as_deref()
                .map(|h| sanitize_terminal_field(h, MAX_TERMINAL_FIELD_LEN))
                .transpose()?;
            let device_name = dev
                .device_name
                .as_deref()
                .map(|n| sanitize_terminal_field(n, MAX_TERMINAL_FIELD_LEN))
                .transpose()?;
            sanitized_reactivated.push((pk_hex, handle, device_name, dev.revoked_at_seq));
        }

        let _ = writeln!(writer);
        let _ = writeln!(writer, "=== Hogman Owner Confirmation Required ===");
        let _ = writeln!(writer, "  Operation: {:?}", request.kind);
        let _ = writeln!(writer, "  Pen:       {pen_slug}");
        let _ = writeln!(writer, "  Target:    {target}");
        if !summary.is_empty() {
            let _ = writeln!(writer, "  Summary:   {summary}");
        }
        if request.kind == super::OwnerMutationKind::ApproveDevice {
            let _ = writeln!(writer, "  WARNING:   {}", crate::ops::SAS_VERIFY_CODE_WARNING);
        }
        if !sanitized_reactivated.is_empty() {
            let _ = writeln!(
                writer,
                "  Reactivated devices ({}):",
                sanitized_reactivated.len()
            );
            for (pk_hex, handle, device_name, revoked_at_seq) in sanitized_reactivated {
                match (handle, device_name) {
                    (Some(h), Some(n)) => {
                        let _ = writeln!(
                            writer,
                            "    - {pk_hex} ({h} / {n}) [was revoked at seq {revoked_at_seq}]"
                        );
                    }
                    (Some(h), None) => {
                        let _ = writeln!(
                            writer,
                            "    - {pk_hex} ({h}) [was revoked at seq {revoked_at_seq}]"
                        );
                    }
                    (None, Some(n)) => {
                        let _ = writeln!(
                            writer,
                            "    - {pk_hex} ({n}) [was revoked at seq {revoked_at_seq}]"
                        );
                    }
                    (None, None) => {
                        let _ = writeln!(
                            writer,
                            "    - {pk_hex} [was revoked at seq {revoked_at_seq}]"
                        );
                    }
                }
            }
        }
        if expected_confirmation_token(request) == "SERVER" {
            let _ = write!(
                writer,
                "Type SERVER to approve server access (grants hosting & ACME rights; anything else denies): "
            );
        } else {
            let _ = write!(writer, "Type 'yes' to approve (anything else denies): ");
        }
        let _ = writer.flush();
        Ok(())
    }

    /// Evaluates an interactive confirmation prompt against an explicit `BufRead` + `Write`
    /// pair (used directly by unit tests to verify strict `"SERVER"` / `"yes"` matching and denial paths).
    #[cfg(test)]
    pub(crate) fn evaluate_prompt_io<R: BufRead, W: Write>(
        request: &OwnerMutationRequest,
        reader: &mut R,
        writer: &mut W,
    ) -> OwnerConfirmDecision {
        if let Err(reason) = Self::format_prompt(request, writer) {
            return OwnerConfirmDecision::Denied(reason);
        }
        let expected = expected_confirmation_token(request);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => OwnerConfirmDecision::Denied("confirmation canceled (EOF)".to_owned()),
            Ok(_) if line.trim() == expected => OwnerConfirmDecision::Approved,
            Ok(_) => OwnerConfirmDecision::Denied(format!(
                "operator did not confirm with '{expected}'"
            )),
            Err(err) => {
                OwnerConfirmDecision::Denied(format!("failed reading confirmation input: {err}"))
            }
        }
    }
}

fn spawn_stdin_line_reader() -> io::Result<mpsc::Receiver<LineResult>> {
    let (tx, rx) = mpsc::channel::<LineResult>(4);
    std::thread::Builder::new()
        .name("hogman-owner-confirm-stdin".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut lock = stdin.lock();
            loop {
                let mut line = String::new();
                match lock.read_line(&mut line) {
                    Ok(0) => {
                        let _ = tx.blocking_send(Ok(None));
                        break;
                    }
                    Ok(_) => {
                        if tx.blocking_send(Ok(Some(line))).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.blocking_send(Err(err));
                        break;
                    }
                }
            }
        })?;
    Ok(rx)
}

impl OwnerConfirmGate for TerminalOwnerConfirmGate {
    fn confirm(&self, request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        let req = request.clone();
        Box::pin(async move {
            let mut prompt_buf = Vec::new();
            if let Err(reason) = Self::format_prompt(&req, &mut prompt_buf) {
                return OwnerConfirmDecision::Denied(reason);
            }
            if !self.is_interactive() {
                return OwnerConfirmDecision::Denied(NON_INTERACTIVE_DENIAL_MSG.to_owned());
            }

            let mut guard = self.prompt_lock.lock().await;

            // Re-check terminal status after acquiring lock.
            if !self.is_interactive() {
                return OwnerConfirmDecision::Denied(NON_INTERACTIVE_DENIAL_MSG.to_owned());
            }

            if guard.rx.is_none() {
                match spawn_stdin_line_reader() {
                    Ok(rx) => guard.rx = Some(rx),
                    Err(err) => {
                        return OwnerConfirmDecision::Denied(format!(
                            "failed starting terminal confirmation reader: {err}"
                        ));
                    }
                }
            }

            let rx = guard.rx.as_mut().expect("checked Some");
            // Drain any stale buffered lines entered before this prompt appeared.
            while rx.try_recv().is_ok() {}

            let _ = tokio::task::spawn_blocking(move || {
                let stderr = io::stderr();
                let mut stderr_lock = stderr.lock();
                let _ = stderr_lock.write_all(&prompt_buf);
                let _ = stderr_lock.flush();
            })
            .await;

            let expected = expected_confirmation_token(&req);
            match tokio::time::timeout(self.timeout, rx.recv()).await {
                Ok(Some(Ok(Some(line)))) if line.trim() == expected => {
                    OwnerConfirmDecision::Approved
                }
                Ok(Some(Ok(Some(_)))) => OwnerConfirmDecision::Denied(format!(
                    "operator did not confirm with '{expected}'"
                )),
                Ok(Some(Ok(None))) | Ok(None) => {
                    guard.rx = None;
                    OwnerConfirmDecision::Denied("confirmation canceled (EOF)".to_owned())
                }
                Ok(Some(Err(err))) => {
                    guard.rx = None;
                    OwnerConfirmDecision::Denied(format!(
                        "failed reading confirmation input: {err}"
                    ))
                }
                Err(_) => OwnerConfirmDecision::Denied(format!(
                    "terminal confirmation timed out after {}s",
                    self.timeout.as_secs()
                )),
            }
        })
    }
}
