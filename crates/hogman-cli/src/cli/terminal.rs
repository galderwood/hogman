//! Pure-Rust (`#![forbid(unsafe_code)]`) terminal input/display helpers:
//! - OS hostname discovery sanitized for `DirectorySnapshot` `device_name`
//! - RAII no-echo guard (`/bin/stty -echo` on Unix; `crossterm` raw mode on non-Unix) for
//!   interactive secret/invite/door-key prompts
//! - Defensive display sanitization for terminal output.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::bail;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    DefaultDeviceNameProposal, MAX_DEVICE_NAME_LEN, is_forbidden_display_char,
    normalize_and_validate_device_name, normalize_member_handle,
    propose_default_device_name_from_hostname,
};

use crate::config::HogmanConfig;

use super::knock::ApprovePromptIo;

/// Visibility hint displayed above the interactive `Device name [<default>]:` prompt (`#4675`).
pub const DEVICE_NAME_VISIBILITY_HINT: &str =
    "Visible to pen members in the encrypted directory; press Enter to keep default.";

/// Discovers this machine's hostname using pure-Rust safe fallbacks (`HOSTNAME` / `COMPUTERNAME`
/// env var -> `/etc/hostname` -> `hostname` command) and derives a non-truncating
/// [`DefaultDeviceNameProposal`] (`D-56`, `#4675`).
pub fn propose_default_device_name() -> DefaultDeviceNameProposal {
    let raw = read_hostname_candidate();
    propose_default_device_name_from_raw(raw.as_deref())
}

/// Returns `DefaultDeviceNameProposal::Valid(config.device_name)` when configured, otherwise
/// [`propose_default_device_name`].
pub fn propose_default_device_name_with_config(config: &HogmanConfig) -> DefaultDeviceNameProposal {
    if let Ok(Some(dn)) = config.normalized_device_name() {
        DefaultDeviceNameProposal::Valid(dn)
    } else {
        propose_default_device_name()
    }
}

pub(crate) fn propose_default_device_name_from_raw(raw: Option<&str>) -> DefaultDeviceNameProposal {
    let Some(candidate) = raw else {
        return DefaultDeviceNameProposal::Empty;
    };
    let first_line = candidate.lines().next().unwrap_or("");
    propose_default_device_name_from_hostname(first_line)
}

/// Resolves a [`DefaultDeviceNameProposal`] strictly for non-interactive callers (zero truncation,
/// failing closed on `TooLong` or `Empty` with actionable `--device-name` guidance).
pub fn resolve_default_device_name_non_interactive(
    proposal: &DefaultDeviceNameProposal,
) -> anyhow::Result<String> {
    match proposal {
        DefaultDeviceNameProposal::Valid(name) => Ok(normalize_and_validate_device_name(name)?),
        DefaultDeviceNameProposal::TooLong(full_proposal) => bail!(
            "derived default device name '{}' ({} chars) exceeds maximum length of {MAX_DEVICE_NAME_LEN} characters; pass --device-name <name> (1..={MAX_DEVICE_NAME_LEN} chars, [a-z0-9-])",
            sanitize_cli_display(full_proposal),
            full_proposal.len()
        ),
        DefaultDeviceNameProposal::Empty => bail!(
            "could not derive a valid default device name from OS hostname; pass --device-name <name> (1..={MAX_DEVICE_NAME_LEN} chars, [a-z0-9-])"
        ),
    }
}

/// Discovers this machine's hostname and returns a strictly valid default device name, failing
/// closed without truncation if the derived name exceeds 32 characters or is empty (`D-56`).
pub fn default_device_name() -> anyhow::Result<String> {
    resolve_default_device_name_non_interactive(&propose_default_device_name())
}

/// Returns `config.device_name` (normalized) if configured, otherwise [`default_device_name`].
pub fn default_device_name_with_config(config: &HogmanConfig) -> anyhow::Result<String> {
    resolve_default_device_name_non_interactive(&propose_default_device_name_with_config(config))
}

fn strip_line_endings(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n'])
}

/// Interactive `Pen name:` prompt for `hogman init` (validates via [`validate_pen_slug`]).
pub fn prompt_pen_name_with_io<IO: ApprovePromptIo>(io: &mut IO) -> anyhow::Result<String> {
    io.write_prompt("Pen name: ")?;
    let Some(line) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let entered = strip_line_endings(&line).trim();
    validate_pen_slug(entered)?;
    Ok(entered.to_owned())
}

/// Interactive `Your handle:` / `Your handle [<default>]:` prompt for `hogman init` /
/// `hogman join` (normalizes & validates via [`normalize_member_handle`]).
///
/// When `default_handle` is `Some(d)`, displays `sanitize_cli_display(d)` in brackets and accepts
/// `normalize_member_handle(d)?` on empty Enter (failing closed if invalid). When `None`, prompts
/// `"Your handle: "` with no default.
pub fn prompt_handle_with_default_io<IO: ApprovePromptIo>(
    default_handle: Option<&str>,
    io: &mut IO,
) -> anyhow::Result<String> {
    match default_handle {
        Some(default) => {
            io.write_prompt(&format!(
                "Your handle [{}]: ",
                sanitize_cli_display(default)
            ))?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            if entered.is_empty() {
                return Ok(normalize_member_handle(default)?);
            }
            Ok(normalize_member_handle(entered)?)
        }
        None => {
            io.write_prompt("Your handle: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            Ok(normalize_member_handle(entered)?)
        }
    }
}

/// Interactive `Your handle:` prompt for `hogman init` / `hogman join`
/// (normalizes & validates via [`normalize_member_handle`]).
pub fn prompt_handle_with_io<IO: ApprovePromptIo>(io: &mut IO) -> anyhow::Result<String> {
    prompt_handle_with_default_io(None, io)
}

/// Normalizes an OS username (`USER` / `LOGNAME` / `USERNAME`) into a suggested default handle
/// for interactive `hogman init`. Returns `None` if absent, empty, invalid, or `"owner"`.
pub fn propose_default_handle_from_os_user(raw: Option<&str>) -> Option<String> {
    let norm = normalize_member_handle(raw?).ok()?;
    if norm == "owner" {
        return None;
    }
    Some(norm)
}

/// Interactive `Device name` prompt handling all [`DefaultDeviceNameProposal`] variants without
/// silent truncation (`D-56`, `#4675`):
/// - `Valid(default)`: displays [`DEVICE_NAME_VISIBILITY_HINT`], prompts `Device name [<default>]: `,
///   Enter accepts `<default>`.
/// - `TooLong(full_proposal)`: displays the FULL un-truncated proposal, notes it exceeds 32 chars,
///   and requires the user to type a valid `<= 32`-char name (Enter fails closed).
/// - `Empty`: prompts `Device name: ` without a default (Enter fails closed).
pub fn prompt_device_name_proposal_with_io<IO: ApprovePromptIo>(
    proposal: &DefaultDeviceNameProposal,
    io: &mut IO,
) -> anyhow::Result<String> {
    let hint = super::style::dim(DEVICE_NAME_VISIBILITY_HINT, io.use_stderr_color());
    io.write_prompt(&format!("{hint}\n"))?;
    match proposal {
        DefaultDeviceNameProposal::Valid(default) => {
            io.write_prompt(&format!(
                "Device name [{}]: ",
                sanitize_cli_display(default)
            ))?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            if entered.is_empty() {
                return Ok(normalize_and_validate_device_name(default)?);
            }
            Ok(normalize_and_validate_device_name(entered)?)
        }
        DefaultDeviceNameProposal::TooLong(full_proposal) => {
            io.write_prompt(&format!(
                "Hostname-derived device name '{}' ({} chars) exceeds the {MAX_DEVICE_NAME_LEN}-character limit; enter a name of at most {MAX_DEVICE_NAME_LEN} chars ([a-z0-9-]).\n",
                sanitize_cli_display(full_proposal),
                full_proposal.len()
            ))?;
            io.write_prompt("Device name: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            if entered.is_empty() {
                bail!(
                    "device name is required (derived hostname '{}' exceeds {MAX_DEVICE_NAME_LEN} characters; type a valid name <= {MAX_DEVICE_NAME_LEN} chars)",
                    sanitize_cli_display(full_proposal)
                );
            }
            Ok(normalize_and_validate_device_name(entered)?)
        }
        DefaultDeviceNameProposal::Empty => {
            io.write_prompt("Device name: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            if entered.is_empty() {
                bail!("device name is required (1..={MAX_DEVICE_NAME_LEN} chars, [a-z0-9-])");
            }
            Ok(normalize_and_validate_device_name(entered)?)
        }
    }
}

/// Interactive `Device name [<default>]:` prompt (`#4675`):
/// - Displays [`DEVICE_NAME_VISIBILITY_HINT`]
/// - Pressing Enter keeps `default` when valid
/// - Any typed input is strictly validated via [`normalize_and_validate_device_name`]
///   (rejects invalid/over-long inputs; NEVER silently truncates).
pub fn prompt_device_name_with_io<IO: ApprovePromptIo>(
    default: &str,
    io: &mut IO,
) -> anyhow::Result<String> {
    let proposal = match normalize_and_validate_device_name(default) {
        Ok(valid) => DefaultDeviceNameProposal::Valid(valid),
        Err(_) => propose_default_device_name_from_hostname(default),
    };
    prompt_device_name_proposal_with_io(&proposal, io)
}

fn read_hostname_candidate() -> Option<String> {
    #[cfg(windows)]
    if let Ok(v) = std::env::var("COMPUTERNAME")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    if let Ok(v) = std::env::var("HOSTNAME")
        && !v.trim().is_empty()
    {
        return Some(v);
    }
    #[cfg(unix)]
    if let Ok(contents) = std::fs::read_to_string("/etc/hostname")
        && !contents.trim().is_empty()
    {
        return Some(contents);
    }
    if let Ok(output) = Command::new("hostname")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && output.status.success()
    {
        let s = String::from_utf8_lossy(&output.stdout).into_owned();
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

/// Trusted absolute `stty` locations on Unix (never falls back to PATH lookup).
#[cfg(unix)]
pub(crate) const TRUSTED_STTY_PATHS: &[&str] = &["/bin/stty", "/usr/bin/stty"];

/// Actionable error message returned on Unix when disabling terminal echo fails.
#[cfg(unix)]
pub(crate) const UNIX_NO_ECHO_FAIL_MSG: &str =
    "failed to disable terminal echo; pass the invite key via --stdin instead";

/// Actionable error message returned on non-Unix platforms when disabling terminal echo fails.
#[cfg(not(unix))]
pub(crate) const NON_UNIX_NO_ECHO_FAIL_MSG: &str =
    "failed to disable terminal echo; pass the invite key via --stdin instead";

/// Pure-Rust RAII guard disabling terminal echo and restoring it unconditionally on [`Drop`]:
/// - On Unix: invokes trusted absolute `/bin/stty -echo` or `/usr/bin/stty -echo` and restores
///   `stty echo` on drop.
/// - On non-Unix (Windows): enables raw mode via `crossterm::terminal::enable_raw_mode()` (which
///   disables console echo) and restores `crossterm::terminal::disable_raw_mode()` on drop.
///
/// Always fails closed if terminal echo cannot be disabled so secrets are never echoed.
pub struct NoEchoGuard {
    #[cfg(unix)]
    stty_bin: String,
    #[cfg(not(unix))]
    raw_mode_enabled: bool,
}

impl NoEchoGuard {
    /// Disables terminal echo on the inherited TTY stdin, failing closed with `fallback_hint` if
    /// disabling echo is unsupported or fails on this platform/terminal.
    pub fn disable_echo_with_fallback(fallback_hint: &str) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            let msg = format!("failed to disable terminal echo; {fallback_hint}");
            let Some(stty_bin) = resolve_stty_path() else {
                anyhow::bail!("{msg}");
            };
            Self::disable_echo_with_bin_and_msg(stty_bin, &msg)
        }
        #[cfg(not(unix))]
        {
            use std::io::IsTerminal;
            let msg = format!("failed to disable terminal echo; {fallback_hint}");
            if !io::stdin().is_terminal() {
                anyhow::bail!("{msg}");
            }
            if crossterm::terminal::enable_raw_mode().is_err() {
                anyhow::bail!("{msg}");
            }
            Ok(Self {
                raw_mode_enabled: true,
            })
        }
    }

    /// Disables terminal echo on the inherited TTY stdin, failing closed if disabling echo
    /// is unsupported or fails on this platform/terminal.
    pub fn disable_echo() -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            let Some(stty_bin) = resolve_stty_path() else {
                anyhow::bail!("{UNIX_NO_ECHO_FAIL_MSG}");
            };
            Self::disable_echo_with_bin(stty_bin)
        }
        #[cfg(not(unix))]
        {
            use std::io::IsTerminal;
            if !io::stdin().is_terminal() {
                anyhow::bail!("{NON_UNIX_NO_ECHO_FAIL_MSG}");
            }
            if crossterm::terminal::enable_raw_mode().is_err() {
                anyhow::bail!("{NON_UNIX_NO_ECHO_FAIL_MSG}");
            }
            Ok(Self {
                raw_mode_enabled: true,
            })
        }
    }

    #[cfg(unix)]
    pub(crate) fn disable_echo_with_bin(stty_bin: &str) -> anyhow::Result<Self> {
        Self::disable_echo_with_bin_and_msg(stty_bin, UNIX_NO_ECHO_FAIL_MSG)
    }

    #[cfg(unix)]
    fn disable_echo_with_bin_and_msg(stty_bin: &str, fail_msg: &str) -> anyhow::Result<Self> {
        let bin_path = Path::new(stty_bin);
        if !bin_path.is_absolute() || !bin_path.is_file() {
            anyhow::bail!("{fail_msg}");
        }
        let ok = Command::new(stty_bin)
            .arg("-echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            anyhow::bail!("{fail_msg}");
        }
        Ok(Self {
            stty_bin: stty_bin.to_owned(),
        })
    }
}

impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let _ = Command::new(&self.stty_bin)
                .arg("echo")
                .stdin(Stdio::inherit())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(unix))]
        {
            if self.raw_mode_enabled {
                let _ = crossterm::terminal::disable_raw_mode();
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn resolve_trusted_stty_path_in<'a>(candidates: &[&'a str]) -> Option<&'a str> {
    candidates.iter().copied().find(|p| {
        let path = Path::new(p);
        path.is_absolute() && path.is_file()
    })
}

#[cfg(unix)]
fn resolve_stty_path() -> Option<&'static str> {
    resolve_trusted_stty_path_in(TRUSTED_STTY_PATHS)
}

/// Races a blocking secret read receiver against a cancellation/SIGINT future while holding
/// `guard`, guaranteeing `guard` is dropped (restoring terminal echo) BEFORE returning.
pub(crate) async fn read_secret_with_guard_and_cancel<G, C>(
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

/// Maximum permitted byte length of a single secret line read via
/// [`read_secret_line_no_echo`] (`1 KiB`). Inputs exceeding this bound are rejected
/// fail-closed without truncation.
pub const MAX_SECRET_LINE_BYTES: u64 = 1024;

/// Reads a single newline-terminated secret line from `reader` bounded strictly to
/// `max_bytes` using `Read::take(max_bytes + 1)`, rejecting oversized inputs without
/// truncating and zeroizing the raw buffer on drop.
pub(crate) fn read_bounded_secret_line<R: BufRead>(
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
pub(crate) enum SecretKeyStep {
    Continue,
    Submit,
    Cancel,
}

/// Applies a single `crossterm::event::Event` to `buf` without echoing, strictly enforcing
/// `max_bytes` without silent truncation:
/// - Handles `KeyEventKind::Press` keystrokes only (ignoring `Release` / `Repeat` so Windows
///   console release events never double characters).
/// - Supports `Enter` (and Ctrl+M / Ctrl+J) to submit, `Backspace` (and Ctrl+H) to delete,
///   `Ctrl+C` to zeroize and abort cleanly, printable characters (including Windows AltGr where
///   both `CONTROL` and `ALT` modifiers are set), and single-line `Event::Paste` payloads.
pub(crate) fn apply_secret_key_event(
    buf: &mut Zeroizing<String>,
    event: Event,
    max_bytes: usize,
) -> io::Result<SecretKeyStep> {
    match event {
        Event::Key(key) => {
            if key.kind != KeyEventKind::Press {
                return Ok(SecretKeyStep::Continue);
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
                        buf.pop();
                        Ok(SecretKeyStep::Continue)
                    }
                    _ => Ok(SecretKeyStep::Continue),
                };
            }
            if alt_only {
                return Ok(SecretKeyStep::Continue);
            }
            match key.code {
                KeyCode::Enter => Ok(SecretKeyStep::Submit),
                KeyCode::Backspace => {
                    buf.pop();
                    Ok(SecretKeyStep::Continue)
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
                    Ok(SecretKeyStep::Continue)
                }
                _ => Ok(SecretKeyStep::Continue),
            }
        }
        Event::Paste(mut pasted) => {
            let (line, saw_newline) = match pasted.find(['\r', '\n']) {
                Some(idx) => (&pasted[..idx], true),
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
            buf.push_str(line);
            pasted.zeroize();
            if saw_newline {
                Ok(SecretKeyStep::Submit)
            } else {
                Ok(SecretKeyStep::Continue)
            }
        }
        _ => Ok(SecretKeyStep::Continue),
    }
}

/// Drives a cancellable terminal-event loop reading one no-echo secret line into a
/// [`Zeroizing<String>`], bounded strictly to `max_bytes` without truncation.
///
/// When `trim_whitespace` is `false` (used for owner passwords), leading and trailing spaces
/// are preserved verbatim so interactive prompts match `--password-file` byte-for-byte.
pub(crate) fn read_line_from_event_source<P, R>(
    max_bytes: u64,
    trim_whitespace: bool,
    cancel: &AtomicBool,
    mut poll_fn: P,
    mut read_fn: R,
) -> io::Result<Option<Zeroizing<String>>>
where
    P: FnMut() -> io::Result<bool>,
    R: FnMut() -> io::Result<Event>,
{
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let mut buf = Zeroizing::new(String::new());
    loop {
        if cancel.load(Ordering::Acquire) {
            buf.zeroize();
            return Ok(None);
        }
        if !poll_fn()? {
            continue;
        }
        if cancel.load(Ordering::Acquire) {
            buf.zeroize();
            return Ok(None);
        }
        let event = read_fn()?;
        match apply_secret_key_event(&mut buf, event, cap)? {
            SecretKeyStep::Continue => {}
            SecretKeyStep::Submit => {
                if trim_whitespace {
                    let trimmed = Zeroizing::new(buf.trim().to_owned());
                    buf.zeroize();
                    return Ok(Some(trimmed));
                }
                return Ok(Some(buf));
            }
            SecretKeyStep::Cancel => {
                buf.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "canceled by interrupt",
                ));
            }
        }
    }
}

/// Drives a cancellable terminal-event loop reading one trimmed no-echo secret line
/// (for invite tokens, claim codes, and door keys).
#[cfg(any(not(unix), test))]
pub(crate) fn read_secret_line_from_event_source<P, R>(
    max_bytes: u64,
    cancel: &AtomicBool,
    poll_fn: P,
    read_fn: R,
) -> io::Result<Option<Zeroizing<String>>>
where
    P: FnMut() -> io::Result<bool>,
    R: FnMut() -> io::Result<Event>,
{
    read_line_from_event_source(max_bytes, true, cancel, poll_fn, read_fn)
}

struct CrosstermRawModeGuard;

impl CrosstermRawModeGuard {
    fn enter() -> anyhow::Result<Self> {
        crossterm::terminal::enable_raw_mode().map_err(|err| {
            anyhow::anyhow!(
                "failed to disable terminal echo ({err}); pass --password-file <path|-> instead"
            )
        })?;
        Ok(Self)
    }
}

impl Drop for CrosstermRawModeGuard {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// Cross-platform pure-Rust no-echo owner-password prompt using `crossterm` raw mode
/// (zero `/bin/stty` fork, zero `.trim()` — preserves leading and trailing spaces verbatim).
///
/// Fails closed if `hogman vt100` is active (must use the in-TUI unlock modal instead) or if
/// stdin is not an interactive terminal.
pub fn read_password_no_echo(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    if crate::tui::is_tui_active() {
        bail!("cannot prompt for owner password on stdin while hogman vt100 is active; press U in the console to unlock");
    }
    if !io::stdin().is_terminal() {
        bail!(
            "owner password prompt requires an interactive terminal; pass --password-file <path|-> instead"
        );
    }
    let guard = CrosstermRawModeGuard::enter()?;
    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    drop(stderr);

    let never_cancel = AtomicBool::new(false);
    let res = read_line_from_event_source(
        crate::state::MAX_OWNER_PASSWORD_BYTES as u64,
        false,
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

/// Interactively prompts for and confirms a new owner password (`>= 12` chars, `<= 1024 B`,
/// no ASCII control characters, leading/trailing spaces preserved verbatim).
pub fn read_new_owner_password_interactive(label: &str) -> anyhow::Result<Zeroizing<String>> {
    let pw = read_password_no_echo(&format!("{label}: "))?;
    crate::state::validate_new_owner_password(&pw)?;
    let confirm = read_password_no_echo("Confirm owner password: ")?;
    if pw.as_str() != confirm.as_str() {
        bail!("owner passwords did not match");
    }
    Ok(pw)
}

/// Reads an owner password from a hardened `0600`/`0400` file (`O_NOFOLLOW | O_NONBLOCK`,
/// owner UID on Unix, non-reparse-point on Windows) or `-` for stdin, stripping strictly ONE
/// trailing `\r?\n` line ending without trimming spaces.
pub fn read_password_from_file_or_stdin(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    // Permit +2 bytes for a single trailing CRLF before stripping; post-strip limit is strictly
    // `MAX_OWNER_PASSWORD_BYTES`.
    let raw_cap = crate::state::MAX_OWNER_PASSWORD_BYTES + 2;
    let raw: Zeroizing<Vec<u8>> = if path == Path::new("-") {
        let mut buf = Zeroizing::new(Vec::new());
        io::stdin()
            .lock()
            .take((raw_cap + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > raw_cap {
            bail!(
                "owner password on stdin exceeds maximum length of {} bytes",
                crate::state::MAX_OWNER_PASSWORD_BYTES
            );
        }
        buf
    } else {
        match crate::state::read_private_file_bounded_readonly(path, raw_cap)? {
            Some(buf) => buf,
            None => bail!(
                "owner password file '{}' does not exist",
                sanitize_cli_display(&path.display().to_string())
            ),
        }
    };
    let text = std::str::from_utf8(&raw)
        .map_err(|_| anyhow::anyhow!("owner password input is not valid UTF-8"))?;
    let stripped = crate::state::strip_single_trailing_newline(text);
    let pw = Zeroizing::new(stripped.to_owned());
    crate::state::validate_unlock_owner_password(&pw)?;
    Ok(pw)
}

/// Synchronously reads a single bounded secret line while `guard` is active:
/// - On Unix: reads from canonical stdin with `stty -echo` active.
/// - On non-Unix (Windows): reads keystrokes via `crossterm::event::read()` while raw mode is
///   active (handling Enter, Backspace, and Ctrl-C cleanly without echoing).
pub(crate) fn read_secret_line_with_active_guard(
    _guard: &NoEchoGuard,
    max_bytes: u64,
) -> io::Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        read_bounded_secret_line(io::stdin().lock(), max_bytes)
    }
    #[cfg(not(unix))]
    {
        let never_cancel = AtomicBool::new(false);
        read_secret_line_from_event_source(
            max_bytes,
            &never_cancel,
            || Ok(true),
            crossterm::event::read,
        )?
        .ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, "canceled by interrupt"))
    }
}

/// Prompts `prompt` on stderr with terminal echo disabled via [`NoEchoGuard`], reads one line
/// from stdin into a bounded [`Zeroizing`] buffer (`<= MAX_SECRET_LINE_BYTES`) while handling
/// Ctrl-C cleanly so echo is always restored, and returns the trimmed secret.
///
/// Fails closed if terminal echo cannot be disabled (never reads the secret with echo ON)
/// or if the entered line exceeds [`MAX_SECRET_LINE_BYTES`].
pub async fn read_secret_line_no_echo(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    // Fail closed BEFORE printing the interactive prompt if terminal echo cannot be disabled.
    let guard = NoEchoGuard::disable_echo()?;
    read_secret_line_with_guard(guard, prompt).await
}

/// Same as [`read_secret_line_no_echo`], using a caller-specific `fallback_hint` if disabling
/// terminal echo fails.
pub async fn read_secret_line_no_echo_with_fallback(
    prompt: &str,
    fallback_hint: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let guard = NoEchoGuard::disable_echo_with_fallback(fallback_hint)?;
    read_secret_line_with_guard(guard, prompt).await
}

async fn read_secret_line_with_guard(
    guard: NoEchoGuard,
    prompt: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    drop(stderr);

    let (tx, rx) = tokio::sync::oneshot::channel::<io::Result<Zeroizing<String>>>();

    #[cfg(unix)]
    {
        std::thread::Builder::new()
            .name("hogman-secret-stdin".to_owned())
            .spawn(move || {
                let res = read_bounded_secret_line(io::stdin().lock(), MAX_SECRET_LINE_BYTES);
                let _ = tx.send(res);
            })
            .map_err(|err| anyhow::anyhow!("failed spawning stdin reader thread: {err}"))?;

        let outcome = read_secret_with_guard_and_cancel(guard, rx, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
        let _ = writeln!(io::stderr());
        outcome
    }

    #[cfg(not(unix))]
    {
        use std::sync::Arc;
        use std::time::Duration;

        struct CancelAndRestoreGuard {
            cancel: Arc<AtomicBool>,
            _no_echo: NoEchoGuard,
        }

        impl Drop for CancelAndRestoreGuard {
            fn drop(&mut self) {
                self.cancel.store(true, Ordering::Release);
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_thread = Arc::clone(&cancel);
        std::thread::Builder::new()
            .name("hogman-secret-stdin".to_owned())
            .spawn(move || {
                let res = read_secret_line_from_event_source(
                    MAX_SECRET_LINE_BYTES,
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

        let combined_guard = CancelAndRestoreGuard {
            cancel,
            _no_echo: guard,
        };
        let outcome = read_secret_with_guard_and_cancel(combined_guard, rx, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
        let _ = writeln!(io::stderr());
        outcome
    }
}

/// Escapes any forbidden control, BiDi, zero-width, variation-selector, or Unicode tag
/// character via the shared [`hogman_dag::is_forbidden_display_char`] predicate before writing
/// untrusted metadata to a terminal.
pub fn sanitize_cli_display(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if is_forbidden_display_char(ch) {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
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

    struct ScriptedIo {
        prompts: String,
        replies: std::collections::VecDeque<Option<String>>,
    }

    impl ScriptedIo {
        fn new(replies: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                prompts: String::new(),
                replies: replies.into_iter().map(|r| r.map(str::to_owned)).collect(),
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
        fn write_prompt(&mut self, text: &str) -> io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.replies.pop_front().flatten())
        }

        fn write_output(&mut self, _text: &str) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn prompt_handle_with_default_io_handles_default_override_invalid_and_none() {
        // Enter accepts valid default.
        let mut io_accept = ScriptedIo::new([Some("\n")]);
        let got = prompt_handle_with_default_io(Some("Alice"), &mut io_accept)
            .expect("empty enter accepts default");
        assert_eq!(got, "alice");
        assert_eq!(io_accept.prompts, "Your handle [Alice]: ");

        // Explicit input overrides default.
        let mut io_override = ScriptedIo::new([Some("  Bob_1 \r\n")]);
        let got = prompt_handle_with_default_io(Some("alice"), &mut io_override)
            .expect("explicit input overrides default");
        assert_eq!(got, "bob_1");
        assert_eq!(io_override.prompts, "Your handle [alice]: ");

        // Control chars in default are escaped in prompt.
        let mut io_escape = ScriptedIo::new([Some("carol\n")]);
        let got = prompt_handle_with_default_io(Some("a\x1b[31m"), &mut io_escape)
            .expect("valid override succeeds");
        assert_eq!(got, "carol");
        assert!(!io_escape.prompts.contains('\x1b'));
        assert!(io_escape.prompts.contains("\\u{1b}"));

        // Invalid default fails closed on empty Enter.
        let mut io_invalid = ScriptedIo::new([Some("\n")]);
        let err = prompt_handle_with_default_io(Some("bad handle!"), &mut io_invalid)
            .expect_err("invalid default must fail closed on empty enter");
        assert!(err.to_string().contains("member handle"));

        // `None` preserves exact existing `"Your handle: "` prompt.
        let mut io_none = ScriptedIo::new([Some("dana\n")]);
        let got = prompt_handle_with_default_io(None, &mut io_none).expect("none prompt succeeds");
        assert_eq!(got, "dana");
        assert_eq!(io_none.prompts, "Your handle: ");

        // Empty Enter with `None` fails closed.
        let mut io_none_empty = ScriptedIo::new([Some("\n")]);
        assert!(prompt_handle_with_default_io(None, &mut io_none_empty).is_err());

        // `prompt_handle_with_io` keeps exact existing behavior.
        let mut io_delegate = ScriptedIo::new([Some("eve\n")]);
        let got = prompt_handle_with_io(&mut io_delegate).expect("delegate succeeds");
        assert_eq!(got, "eve");
        assert_eq!(io_delegate.prompts, "Your handle: ");
    }

    #[test]
    fn propose_default_handle_from_os_user_normalizes_and_rejects_invalid_or_owner() {
        assert_eq!(
            propose_default_handle_from_os_user(Some("  Alice_42 \n")),
            Some("alice_42".to_owned())
        );
        assert_eq!(propose_default_handle_from_os_user(None), None);
        assert_eq!(propose_default_handle_from_os_user(Some("")), None);
        assert_eq!(propose_default_handle_from_os_user(Some("   \t  ")), None);
        assert_eq!(propose_default_handle_from_os_user(Some("owner")), None);
        assert_eq!(propose_default_handle_from_os_user(Some("OWNER")), None);
        assert_eq!(
            propose_default_handle_from_os_user(Some("invalid user!")),
            None
        );
        assert_eq!(
            propose_default_handle_from_os_user(Some("alice\nbob")),
            None
        );
        assert_eq!(
            propose_default_handle_from_os_user(Some("-leading-dash")),
            None
        );
    }

    #[test]
    fn secret_event_reader_handles_press_only_backspace_enter_altgr_paste_ctrl_c_and_cap() {
        use crossterm::event::KeyEvent;
        use std::collections::VecDeque;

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

        // 1. Press-only filtering (Windows Release events ignored), Backspace, AltGr, Ctrl-V
        //    ignored, and Enter submission with trimming.
        let mut events = VecDeque::from([
            press(KeyCode::Char(' '), KeyModifiers::NONE),
            press(KeyCode::Char('P'), KeyModifiers::SHIFT),
            release(KeyCode::Char('P')),
            press(KeyCode::Char('I'), KeyModifiers::SHIFT),
            press(KeyCode::Char('X'), KeyModifiers::SHIFT),
            press(KeyCode::Backspace, KeyModifiers::NONE),
            press(KeyCode::Char('G'), KeyModifiers::SHIFT),
            // Ctrl-V must NOT append 'v'.
            press(KeyCode::Char('v'), KeyModifiers::CONTROL),
            // Windows AltGr (CONTROL | ALT) printable character IS accepted.
            press(
                KeyCode::Char('-'),
                KeyModifiers::CONTROL | KeyModifiers::ALT,
            ),
            press(KeyCode::Char('1'), KeyModifiers::NONE),
            press(KeyCode::Enter, KeyModifiers::NONE),
        ]);
        let cancel = AtomicBool::new(false);
        let got = read_secret_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            &cancel,
            || Ok(true),
            || Ok(events.pop_front().expect("event")),
        )
        .expect("event read succeeds")
        .expect("not cancelled");
        assert_eq!(got.as_str(), "PIG-1");

        // 2. Ctrl-C aborts cleanly with Interrupted.
        let mut ctrl_c_events = VecDeque::from([
            press(KeyCode::Char('A'), KeyModifiers::SHIFT),
            press(KeyCode::Char('c'), KeyModifiers::CONTROL),
        ]);
        let err = read_secret_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            &cancel,
            || Ok(true),
            || Ok(ctrl_c_events.pop_front().expect("event")),
        )
        .expect_err("Ctrl-C must abort");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);

        // 3. Oversized input fails closed without silent truncation.
        let mut over_events = VecDeque::from([
            press(KeyCode::Char('a'), KeyModifiers::NONE),
            press(KeyCode::Char('b'), KeyModifiers::NONE),
            press(KeyCode::Char('c'), KeyModifiers::NONE),
            press(KeyCode::Char('d'), KeyModifiers::NONE),
        ]);
        let err = read_secret_line_from_event_source(
            3,
            &cancel,
            || Ok(true),
            || Ok(over_events.pop_front().expect("event")),
        )
        .expect_err("oversized input must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 4. Event::Paste submits on embedded newline without consuming trailing lines.
        let mut paste_events = VecDeque::from([Event::Paste("PIG-AAAA-BBBB\nsecond".to_owned())]);
        let pasted = read_secret_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            &cancel,
            || Ok(true),
            || Ok(paste_events.pop_front().expect("event")),
        )
        .expect("paste succeeds")
        .expect("not cancelled");
        assert_eq!(pasted.as_str(), "PIG-AAAA-BBBB");

        // 5. External cancel checked AFTER poll_fn prevents stealing a pending keystroke!
        let cancel_late = AtomicBool::new(false);
        let mut read_called = false;
        let res = read_secret_line_from_event_source(
            MAX_SECRET_LINE_BYTES,
            &cancel_late,
            || {
                // Simulate browser callback setting cancel while poll() was waiting.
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
    }
}
