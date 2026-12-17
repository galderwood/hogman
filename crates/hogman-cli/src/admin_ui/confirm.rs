//! Interactive terminal confirmation gate for high-privilege Owner mutations
//! triggered via the Local Admin UI (`POST /api/owner/mutate` and
//! `POST /api/actions/subpen/create`).
//!
//! Security contracts:
//! - Checks `std::io::stdin().is_terminal()` up front and immediately fails closed
//!   if stdin is non-interactive (redirected, daemonized, or CI).
//! - Serializes concurrent prompts behind a `tokio::sync::Mutex<()>` so overlapping
//!   HTTP requests never interleave stderr prompts.
//! - Bounds each prompt to a 30-second timeout. For `ApproveDevice`, NEVER prints the
//!   expected 6-digit verify code: fails closed if `expected_verify_code` is missing,
//!   requires the operator to enter the matching 6-digit SAS code shown on the joining
//!   device, and THEN requires exact `line.trim() == "SERVER"` (when
//!   `requires_server_confirm = true`) or `line.trim() == "yes"`. All other mutations
//!   require exact `line.trim() == "yes"`. Denies all other inputs, EOF, errors, or timeouts.
//! - Uses a single reusable OS stdin reader thread + bounded channel so a timed-out
//!   prompt never deadlocks subsequent prompts on `stdin.lock()` or hangs Tokio
//!   runtime shutdown.

use std::fmt;
use std::io::{self, BufRead, IsTerminal, Write};
use std::time::Duration;

use tokio::sync::{Mutex, mpsc};

use hogman_dag::parse_verify_code;

use crate::cli::VERIFY_CODE_PROMPT;

use super::{ConfirmFuture, OwnerConfirmDecision, OwnerConfirmGate, OwnerMutationKind, OwnerMutationRequest};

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
    if request.kind == OwnerMutationKind::ApproveDevice && request.requires_server_confirm {
        "SERVER"
    } else {
        "yes"
    }
}

/// Validates a typed 6-digit SAS verify code line against `expected_code` without ever
/// echoing `expected_code` in error messages.
fn verify_entered_sas_code(line: &str, expected_code: u32) -> Result<(), String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("verify code not entered".to_owned());
    }
    let parsed = parse_verify_code(trimmed)
        .map_err(|_| "invalid 6-digit verify code format (expected NNN-NNN)".to_owned())?;
    if parsed != expected_code {
        return Err("verify code does not match joining device".to_owned());
    }
    Ok(())
}

/// Writes the final confirmation action prompt (`SERVER` for server approvals, `yes` otherwise).
fn write_final_confirm_prompt(request: &OwnerMutationRequest, writer: &mut impl Write) {
    if expected_confirmation_token(request) == "SERVER" {
        let _ = write!(
            writer,
            "Type SERVER to approve server access (grants hosting & ACME rights; anything else denies): "
        );
    } else {
        let _ = write!(writer, "Type 'yes' to approve (anything else denies): ");
    }
    let _ = writer.flush();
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

    /// Validates request fields and writes the initial prompt header + first input prompt
    /// (for `ApproveDevice`: the 6-digit SAS verify code prompt, NEVER revealing the expected
    /// code; for all other actions: the final `'yes'` confirmation prompt).
    ///
    /// Returns `Ok(Some(expected_verify_code))` for `ApproveDevice` (failing closed if missing)
    /// and `Ok(None)` for all other mutation kinds.
    fn format_initial_prompt(
        request: &OwnerMutationRequest,
        writer: &mut impl Write,
    ) -> Result<Option<u32>, String> {
        let required_verify_code = if request.kind == OwnerMutationKind::ApproveDevice {
            let Some(code) = request.expected_verify_code else {
                return Err(
                    "approval confirmation missing server-verified expected verify code".to_owned(),
                );
            };
            Some(code)
        } else {
            None
        };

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
        if request.kind == OwnerMutationKind::ApproveDevice {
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
        if required_verify_code.is_some() {
            let _ = write!(writer, "{VERIFY_CODE_PROMPT}");
            let _ = writer.flush();
        } else {
            write_final_confirm_prompt(request, writer);
        }
        Ok(required_verify_code)
    }

    /// Evaluates an interactive confirmation prompt against an explicit `BufRead` + `Write`
    /// pair (used directly by unit tests to verify strict SAS verify-code entry, `"SERVER"` /
    /// `"yes"` matching, and denial paths).
    #[cfg(test)]
    pub(crate) fn evaluate_prompt_io<R: BufRead, W: Write>(
        request: &OwnerMutationRequest,
        reader: &mut R,
        writer: &mut W,
    ) -> OwnerConfirmDecision {
        let required_code = match Self::format_initial_prompt(request, writer) {
            Ok(code) => code,
            Err(reason) => return OwnerConfirmDecision::Denied(reason),
        };

        if let Some(expected_code) = required_code {
            let mut code_line = String::new();
            match reader.read_line(&mut code_line) {
                Ok(0) => {
                    return OwnerConfirmDecision::Denied("confirmation canceled (EOF)".to_owned());
                }
                Ok(_) => {
                    if let Err(reason) = verify_entered_sas_code(&code_line, expected_code) {
                        return OwnerConfirmDecision::Denied(reason);
                    }
                }
                Err(err) => {
                    return OwnerConfirmDecision::Denied(format!(
                        "failed reading verify code input: {err}"
                    ));
                }
            }
            write_final_confirm_prompt(request, writer);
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

async fn write_stderr_bytes(buf: Vec<u8>) {
    let _ = tokio::task::spawn_blocking(move || {
        let stderr = io::stderr();
        let mut stderr_lock = stderr.lock();
        let _ = stderr_lock.write_all(&buf);
        let _ = stderr_lock.flush();
    })
    .await;
}

impl OwnerConfirmGate for TerminalOwnerConfirmGate {
    fn confirm(&self, request: &OwnerMutationRequest) -> ConfirmFuture<'_> {
        let req = request.clone();
        Box::pin(async move {
            let mut prompt_buf = Vec::new();
            let required_code = match Self::format_initial_prompt(&req, &mut prompt_buf) {
                Ok(code) => code,
                Err(reason) => return OwnerConfirmDecision::Denied(reason),
            };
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

            write_stderr_bytes(prompt_buf).await;
            let deadline = tokio::time::Instant::now() + self.timeout;

            if let Some(expected_code) = required_code {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(Ok(Some(line)))) => {
                        if let Err(reason) = verify_entered_sas_code(&line, expected_code) {
                            return OwnerConfirmDecision::Denied(reason);
                        }
                    }
                    Ok(Some(Ok(None))) | Ok(None) => {
                        guard.rx = None;
                        return OwnerConfirmDecision::Denied(
                            "confirmation canceled (EOF)".to_owned(),
                        );
                    }
                    Ok(Some(Err(err))) => {
                        guard.rx = None;
                        return OwnerConfirmDecision::Denied(format!(
                            "failed reading verify code input: {err}"
                        ));
                    }
                    Err(_) => {
                        return OwnerConfirmDecision::Denied(format!(
                            "terminal confirmation timed out after {}s",
                            self.timeout.as_secs()
                        ));
                    }
                }

                let mut confirm_prompt_buf = Vec::new();
                write_final_confirm_prompt(&req, &mut confirm_prompt_buf);
                write_stderr_bytes(confirm_prompt_buf).await;
            }

            let expected = expected_confirmation_token(&req);
            match tokio::time::timeout_at(deadline, rx.recv()).await {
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
