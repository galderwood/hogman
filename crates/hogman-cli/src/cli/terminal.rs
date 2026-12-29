//! Pure-Rust (`#![forbid(unsafe_code)]`) terminal input/display helpers:
//! - OS hostname discovery sanitized for `DirectorySnapshot` `device_name`
//! - Cross-platform RAII `crossterm` raw-mode guard with masked (`*`) and fixed-width pulsing
//!   feedback for interactive secret prompts (and zero-echo non-TTY reads)
//! - Defensive display sanitization for terminal output.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::bail;
use crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    DefaultDeviceNameProposal, MAX_DEVICE_NAME_LEN, is_forbidden_display_char,
    RESERVED_OWN_DEVICE_HANDLE, normalize_and_validate_device_name, normalize_member_handle,
    normalize_member_handle_for_write,
    propose_default_device_name_from_hostname,
};

use crate::config::{
    HogmanConfig, ResolvedPenArg, config_path, mutate_config_atomic, resolve_effective_pen_arg,
};
use crate::state::{ClientStore, PenClientRecord, PenLifecycleStatus};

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
            "derived default device name '{}' ({} chars) exceeds maximum length of {MAX_DEVICE_NAME_LEN} characters; pass --device-name <name> (1-{MAX_DEVICE_NAME_LEN} lowercase letters, digits, or hyphens, starting with a letter or digit)",
            sanitize_cli_display(full_proposal),
            full_proposal.len()
        ),
        DefaultDeviceNameProposal::Empty => bail!(
            "could not derive a valid default device name from OS hostname; pass --device-name <name> (1-{MAX_DEVICE_NAME_LEN} lowercase letters, digits, or hyphens, starting with a letter or digit)"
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
                return Ok(normalize_member_handle_for_write(default)?);
            }
            Ok(normalize_member_handle_for_write(entered)?)
        }
        None => {
            io.write_prompt("Your handle: ")?;
            let Some(line) = io.read_line()? else {
                bail!("canceled (EOF)");
            };
            let entered = strip_line_endings(&line);
            Ok(normalize_member_handle_for_write(entered)?)
        }
    }
}

/// Interactive `Your handle:` prompt for `hogman init` / `hogman join`
/// (normalizes & validates via [`normalize_member_handle_for_write`]).
pub fn prompt_handle_with_io<IO: ApprovePromptIo>(io: &mut IO) -> anyhow::Result<String> {
    prompt_handle_with_default_io(None, io)
}

/// Normalizes an OS username (`USER` / `LOGNAME` / `USERNAME`) into a suggested default handle
/// for interactive `hogman init` / `hogman knock`. Returns `None` if absent, empty, invalid,
/// `"owner"`, or reserved `"own-device"`.
pub fn propose_default_handle_from_os_user(raw: Option<&str>) -> Option<String> {
    let norm = normalize_member_handle_for_write(raw?).ok()?;
    if norm == "owner" {
        return None;
    }
    Some(norm)
}

/// Reads the current OS username from standard environment variables (`USER`, `LOGNAME`, `USERNAME`).
pub(crate) fn read_os_user_env() -> Option<String> {
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
    }
    None
}

/// Proposes a default member handle for interactive `hogman init` / `hogman knock` (`#6101`):
/// 1. `config.normalized_default_handle()` (when present and `!= "owner"`),
/// 2. This device's handle in an existing pen's `DirectorySnapshot` (when `!= "owner"`),
///    preferring `config.default_pen` then sorted pen slug,
/// 3. [`propose_default_handle_from_os_user`].
pub(crate) fn propose_default_handle_with_store_and_config(
    store: Option<&ClientStore>,
    config: &HogmanConfig,
    os_user_raw: Option<&str>,
) -> Option<String> {
    if let Ok(Some(handle)) = config.normalized_default_handle()
        && handle != "owner"
        && handle != RESERVED_OWN_DEVICE_HANDLE
    {
        return Some(handle);
    }
    if let Some(store) = store {
        let mut pens = store.list_pens();
        pens.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug));
        let local_handle = |rec: &PenClientRecord| -> Option<String> {
            let raw = rec
                .directory
                .as_ref()?
                .members
                .get(&rec.device_pubkey)?
                .handle
                .as_str();
            let norm = normalize_member_handle(raw).ok()?;
            (norm != "owner" && norm != RESERVED_OWN_DEVICE_HANDLE).then_some(norm)
        };
        if let Some(from_store) = config
            .default_pen
            .as_deref()
            .and_then(|slug| pens.iter().copied().find(|rec| rec.pen_slug == slug))
            .and_then(local_handle)
            .or_else(|| pens.iter().copied().find_map(local_handle))
        {
            return Some(from_store);
        }
    }
    propose_default_handle_from_os_user(os_user_raw)
}

/// Proposes a default device name for `hogman init` / `hogman knock` (`#6101`):
/// 1. `config.normalized_device_name()`,
/// 2. This device's validated `device_name` in an existing pen's `DirectorySnapshot`,
///    preferring `config.default_pen` then sorted pen slug,
/// 3. OS hostname fallback via [`propose_default_device_name`].
pub(crate) fn propose_default_device_name_with_store_and_config(
    store: Option<&ClientStore>,
    config: &HogmanConfig,
) -> DefaultDeviceNameProposal {
    if let Ok(Some(dn)) = config.normalized_device_name() {
        return DefaultDeviceNameProposal::Valid(dn);
    }
    if let Some(store) = store {
        let mut pens = store.list_pens();
        pens.sort_by(|a, b| a.pen_slug.cmp(&b.pen_slug));
        let local_device_name = |rec: &PenClientRecord| -> Option<String> {
            let raw = rec
                .directory
                .as_ref()?
                .members
                .get(&rec.device_pubkey)?
                .device_name
                .as_str();
            normalize_and_validate_device_name(raw).ok()
        };
        if let Some(from_store) = config
            .default_pen
            .as_deref()
            .and_then(|slug| pens.iter().copied().find(|rec| rec.pen_slug == slug))
            .and_then(local_device_name)
            .or_else(|| pens.iter().copied().find_map(local_device_name))
        {
            return DefaultDeviceNameProposal::Valid(from_store);
        }
    }
    propose_default_device_name()
}

/// Best-effort persistence of chosen `default_handle` (when `!= "owner"`) and `device_name` into
/// `<state_dir>/config.json` after `hogman init` or `hogman knock` commits (`#6101`).
///
/// Respects read-only (`0400`) `config.json` files and logs warnings on write failures so
/// persisting identity defaults NEVER fails an already-committed enrollment.
pub(crate) fn persist_identity_defaults_best_effort(
    state_dir: &Path,
    allow_insecure_http: bool,
    handle: &str,
    device_name: &str,
    overwrite_existing: bool,
) {
    let norm_handle = normalize_member_handle_for_write(handle)
        .ok()
        .filter(|h| h != "owner");
    let norm_device_name = normalize_and_validate_device_name(device_name).ok();
    if norm_handle.is_none() && norm_device_name.is_none() {
        return;
    }

    let cfg_path = config_path(state_dir);
    if let Ok(meta) = std::fs::symlink_metadata(&cfg_path)
        && meta.permissions().readonly()
    {
        tracing::warn!(
            path = %cfg_path.display(),
            "skipping identity default persistence because config.json is read-only"
        );
        return;
    }

    if let Err(err) = mutate_config_atomic(state_dir, allow_insecure_http, |cfg| {
        if let Some(ref h) = norm_handle
            && (overwrite_existing || cfg.default_handle.is_none())
        {
            cfg.default_handle = Some(h.clone());
        }
        if let Some(ref dn) = norm_device_name
            && (overwrite_existing || cfg.device_name.is_none())
        {
            cfg.device_name = Some(dn.clone());
        }
        Ok(())
    }) {
        tracing::warn!(%err, "failed persisting identity defaults to config.json");
    }
}

/// Interactive TTY wrapper around [`resolve_effective_pen_arg`] (`#6101`):
/// when `explicit_pen` is `None`, `allow_multi_default` is `true`, `config.default_pen` is `None`,
/// `!json`, `io.is_prompt_tty()` is `true`, `password_file != Some("-")`, and 2+ active pens
/// exist, presents a numbered menu on stderr accepting `1..=N` or an exact active slug
/// (returning `implicit: false`), canceling on Enter/EOF and bailing on invalid input.
///
/// In all other cases, delegates strictly to pure fail-closed [`resolve_effective_pen_arg`].
pub(crate) fn resolve_effective_pen_or_pick_with_io<IO: ApprovePromptIo>(
    store: &ClientStore,
    config: &HogmanConfig,
    explicit_pen: Option<&str>,
    allow_multi_default: bool,
    json: bool,
    password_file: Option<&Path>,
    io: &mut IO,
) -> anyhow::Result<ResolvedPenArg> {
    let can_pick = explicit_pen.is_none()
        && allow_multi_default
        && config.default_pen.is_none()
        && !json
        && io.is_prompt_tty()
        && password_file != Some(Path::new("-"));
    if !can_pick {
        return resolve_effective_pen_arg(store, config, explicit_pen, allow_multi_default);
    }

    let mut active_slugs: Vec<String> = store
        .list_pens()
        .into_iter()
        .filter(|r| matches!(r.status, PenLifecycleStatus::Active))
        .map(|r| r.pen_slug.clone())
        .collect();
    active_slugs.sort();

    if active_slugs.len() < 2 {
        return resolve_effective_pen_arg(store, config, explicit_pen, allow_multi_default);
    }

    let mut menu = String::from("Multiple active pens:\n");
    for (idx, slug) in active_slugs.iter().enumerate() {
        menu.push_str(&format!("  {}) {}\n", idx + 1, sanitize_cli_display(slug)));
    }
    menu.push_str(&format!(
        "Select pen [1-{}, or Enter to cancel]: ",
        active_slugs.len()
    ));
    io.write_prompt(&menu)?;
    let Some(line) = io.read_line()? else {
        bail!("canceled");
    };
    let trimmed = line.trim();
    if trimmed.is_empty() {
        bail!("canceled");
    }
    if let Ok(choice) = trimmed.parse::<usize>()
        && (1..=active_slugs.len()).contains(&choice)
    {
        return Ok(ResolvedPenArg {
            pen: active_slugs.swap_remove(choice - 1),
            implicit: false,
        });
    }
    if let Some(matched) = active_slugs.iter().find(|s| s.as_str() == trimmed) {
        return Ok(ResolvedPenArg {
            pen: matched.clone(),
            implicit: false,
        });
    }
    bail!(
        "invalid pen selection '{}' (expected 1-{} or an active pen slug)",
        sanitize_cli_display(trimmed),
        active_slugs.len()
    );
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
                "Hostname-derived device name '{}' ({} chars) exceeds the {MAX_DEVICE_NAME_LEN}-character limit; enter a name of 1-{MAX_DEVICE_NAME_LEN} lowercase letters, digits, or hyphens, starting with a letter or digit.\n",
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
                bail!(
                    "device name is required (1-{MAX_DEVICE_NAME_LEN} lowercase letters, digits, or hyphens, starting with a letter or digit)"
                );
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

/// Validates that stdin is an interactive TTY before enabling raw mode for a secret prompt,
/// failing closed with `fallback_hint` otherwise.
pub(crate) fn ensure_tty_for_secret_prompt(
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
/// [`read_structured_secret_line_masked`] (`1 KiB`). Inputs exceeding this bound are rejected
/// fail-closed without truncation.
pub const MAX_SECRET_LINE_BYTES: u64 = 1024;

/// Fixed 5-column pulsing frames rendered for non-length-leaking password prompts.
pub(crate) const PULSE_FRAMES: [&str; 3] = ["[•  ]", "[ • ]", "[  •]"];
const PULSE_BACKSPACE: &[u8] = b"\x08\x08\x08\x08\x08";
const PULSE_ERASE: &[u8] = b"\x08\x08\x08\x08\x08     \x08\x08\x08\x08\x08";

/// Feedback strategy for interactive raw-mode secret prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretFeedbackMode {
    /// Emit zero bytes (used when stderr is not a TTY).
    None,
    /// Emit one `*` per inserted character and `\x08 \x08` per backspace (structured secrets:
    /// door keys, claim codes, 24-word recovery phrases).
    MaskStars,
    /// Emit a fixed 5-column pulsing indicator (`[•  ]` / `[ • ]` / `[  •]`) that advances on
    /// edits and erases completely on empty/submit/cancel/error so password length is never leaked.
    FixedPulse,
}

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
pub(crate) fn apply_secret_key_event(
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
pub(crate) fn read_line_from_event_source<P, R, W>(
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

/// Prints a secret-free confirmation line (`✓ <msg>`) to stderr after an interactive structured
/// secret prompt is validated.
pub(crate) fn emit_secret_received_ok(msg: &str) {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(
        stderr,
        "{} {msg}",
        super::style::ok("✓", super::style::stderr_color(false))
    );
    let _ = stderr.flush();
}

/// Cross-platform pure-Rust owner-password prompt using `crossterm` raw mode with a fixed-width,
/// non-length-leaking pulsing activity indicator (`[•  ]` / `[ • ]` / `[  •]`) when stderr is a
/// TTY and zero echo otherwise (zero `.trim()` — preserves leading and trailing spaces verbatim).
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
        crate::state::MAX_OWNER_PASSWORD_BYTES as u64,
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

/// Synchronously reads a single bounded, trimmed structured secret line (e.g. `hgd1.` door key)
/// under [`CrosstermRawModeGuard`], displaying `*` per character when stderr is a TTY and zero
/// echo otherwise.
pub(crate) fn read_structured_secret_line_masked_sync(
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
        interactive: bool,
    }

    impl ScriptedIo {
        fn new(replies: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                prompts: String::new(),
                replies: replies.into_iter().map(|r| r.map(str::to_owned)).collect(),
                interactive: false,
            }
        }

        fn new_interactive(replies: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                prompts: String::new(),
                replies: replies.into_iter().map(|r| r.map(str::to_owned)).collect(),
                interactive: true,
            }
        }
    }

    impl ApprovePromptIo for ScriptedIo {
        fn is_interactive(&self) -> bool {
            self.interactive
        }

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
    fn secret_event_reader_handles_press_only_backspace_enter_altgr_paste_ctrl_c_esc_and_cap() {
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

        // 1. Press-only filtering (Windows Release events ignored), Backspace (including no-op at
        //    empty), AltGr, Ctrl-V ignored, MaskStars feedback, and Enter submission with trimming.
        let mut events = VecDeque::from([
            // Backspace at empty must be a no-op (must never erase prompt bytes).
            press(KeyCode::Backspace, KeyModifiers::NONE),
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
        // ' ', 'P', 'I', 'X' => 4 stars; Backspace => "\x08 \x08"; 'G', '-', '1' => 3 stars.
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
        assert!(sink_late.is_empty());
    }

    #[test]
    fn secret_event_reader_fixed_pulse_hides_length_and_erases_residue_on_all_exits() {
        use crossterm::event::KeyEvent;
        use std::collections::VecDeque;

        let press = |code: KeyCode, mods: KeyModifiers| -> Event {
            Event::Key(KeyEvent::new_with_kind(code, mods, KeyEventKind::Press))
        };
        let cancel = AtomicBool::new(false);

        // Helper simulating a single terminal line with '\x08' cursor movement.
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

        // 1. Typing cycles fixed 5-column frames, preserves leading/trailing spaces when
        //    trim_whitespace=false, backspacing to empty erases pulse, and Enter leaves ZERO residue!
        let mut events = VecDeque::from([
            press(KeyCode::Backspace, KeyModifiers::NONE), // no-op at empty
            press(KeyCode::Char(' '), KeyModifiers::NONE), // -> [•  ]
            press(KeyCode::Char('a'), KeyModifiers::NONE), // -> [ • ]
            press(KeyCode::Backspace, KeyModifiers::NONE), // non-empty -> [  •]
            press(KeyCode::Backspace, KeyModifiers::NONE), // empty -> erase
            press(KeyCode::Backspace, KeyModifiers::NONE), // no-op at empty
            press(KeyCode::Char(' '), KeyModifiers::NONE), // -> [•  ]
            press(KeyCode::Char('p'), KeyModifiers::NONE), // -> [ • ]
            press(KeyCode::Char('w'), KeyModifiers::NONE), // -> [  •]
            press(KeyCode::Char(' '), KeyModifiers::NONE), // -> [•  ]
            press(KeyCode::Enter, KeyModifiers::NONE),     // -> erase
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
        assert_eq!(final_line.trim(), "", "submit must leave zero visible pulse residue");
        assert_eq!(final_col, 0, "cursor must return to column 0 after erase");

        // 2. Esc cancel erases pulse before returning.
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

        // 3. Oversize error erases pulse before returning.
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

        // 4. Multi-char paste without newline advances pulse by 1 frame (width stays 5, never N).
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
        // Exactly one 5-col frame written + one erase sequence.
        let expected_paste_feedback = [PULSE_FRAMES[0].as_bytes(), PULSE_ERASE].concat();
        assert_eq!(sink_paste, expected_paste_feedback);
    }

    #[test]
    fn secret_paste_rejects_multiline_fail_closed_and_accepts_trailing_whitespace_newline() {
        use crossterm::event::KeyEvent;
        use std::collections::VecDeque;

        let press = |code: KeyCode, mods: KeyModifiers| -> Event {
            Event::Key(KeyEvent::new_with_kind(code, mods, KeyEventKind::Press))
        };
        let cancel = AtomicBool::new(false);

        // 1. Direct apply_secret_key_event: multi-line paste fails closed, zeroizes buffer, and
        //    never leaks any portion of the pasted secret in the error message.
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

        // 2. FixedPulse feedback erases indicator cleanly when multi-line paste is rejected mid-entry.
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

        // 3. Single-line pastes with trailing CRLF or newline + trailing whitespace submit cleanly.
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

    #[test]
    fn resolve_effective_pen_or_pick_interactive_and_fail_closed_gates() {
        use hogman_dag::{Ed25519SecretKey, EntryHash, GroupId};
        use url::Url;

        let rnd: [u8; 8] = hogman_dag::crypto::random_bytes().expect("rng");
        let dir = std::env::temp_dir().join(format!("hm-pick-test-{}", hex::encode(rnd)));
        let mut store = ClientStore::open(dir.clone()).expect("open store");

        let seed_pen = |store: &mut ClientStore, slug: &str| {
            let sk = Ed25519SecretKey::generate().unwrap();
            let gid = GroupId::from_bytes(*blake3::hash(slug.as_bytes()).as_bytes());
            let ghash = EntryHash::from_bytes(*blake3::hash(format!("g:{slug}").as_bytes()).as_bytes());
            let rec = PenClientRecord::new_active(
                gid,
                ghash,
                slug.to_owned(),
                crate::cli::DEFAULT_PEN_APEX.to_owned(),
                sk.public_key(),
                sk.public_key(),
                sk.public_key(),
                1,
                1,
                1,
                1,
                ghash,
                Url::parse("https://registry.example").unwrap(),
                Vec::new(),
                None,
            );
            store.upsert_pen(rec).unwrap();
        };

        seed_pen(&mut store, "beta");
        seed_pen(&mut store, "alpha");
        let empty_cfg = HogmanConfig::default();

        // 1. Pick by number (1-based sorted order: 1=alpha, 2=beta).
        let mut io_num = ScriptedIo::new_interactive([Some("2\n")]);
        let picked_num = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_num,
        )
        .expect("number selection succeeds");
        assert_eq!(picked_num.pen, "beta");
        assert!(!picked_num.implicit);
        assert!(io_num.prompts.contains("1) alpha\n"), "{}", io_num.prompts);
        assert!(io_num.prompts.contains("2) beta\n"), "{}", io_num.prompts);
        assert!(
            io_num
                .prompts
                .contains("Select pen [1-2, or Enter to cancel]: "),
            "{}",
            io_num.prompts
        );

        // 2. Pick by exact slug.
        let mut io_slug = ScriptedIo::new_interactive([Some("alpha\n")]);
        let picked_slug = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_slug,
        )
        .expect("exact slug selection succeeds");
        assert_eq!(picked_slug.pen, "alpha");
        assert!(!picked_slug.implicit);

        // 3. Empty Enter cancels.
        let mut io_enter = ScriptedIo::new_interactive([Some("\n")]);
        let err_enter = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_enter,
        )
        .expect_err("empty enter cancels");
        assert!(err_enter.to_string().contains("canceled"), "{err_enter}");

        // 4. EOF cancels.
        let mut io_eof = ScriptedIo::new_interactive([None]);
        let err_eof = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_eof,
        )
        .expect_err("EOF cancels");
        assert!(err_eof.to_string().contains("canceled"), "{err_eof}");

        // 5. Invalid selection fails closed.
        for bad in ["0\n", "3\n", "gamma\n"] {
            let mut io_bad = ScriptedIo::new_interactive([Some(bad)]);
            let err = resolve_effective_pen_or_pick_with_io(
                &store, &empty_cfg, None, true, false, None, &mut io_bad,
            )
            .expect_err("invalid input must fail");
            assert!(
                err.to_string().contains("invalid pen selection"),
                "bad={bad:?}, err={err}"
            );
        }

        // 6. Non-TTY remains strictly fail-closed without prompting.
        let mut io_non_tty = ScriptedIo::new([Some("1\n")]);
        let err_non_tty = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_non_tty,
        )
        .expect_err("non-TTY must fail closed");
        assert!(
            err_non_tty.to_string().contains("multiple active pens"),
            "{err_non_tty}"
        );
        assert!(io_non_tty.prompts.is_empty());

        // 7. `--json` remains strictly fail-closed without prompting.
        let mut io_json = ScriptedIo::new_interactive([Some("1\n")]);
        let err_json = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, true, None, &mut io_json,
        )
        .expect_err("--json must fail closed");
        assert!(
            err_json.to_string().contains("multiple active pens"),
            "{err_json}"
        );
        assert!(io_json.prompts.is_empty());

        // 8. Stale `config.default_pen` fails closed (never silently prompts over stale config).
        let stale_cfg = HogmanConfig {
            default_pen: Some("deleted-pen".to_owned()),
            ..Default::default()
        };
        let mut io_stale = ScriptedIo::new_interactive([Some("1\n")]);
        let err_stale = resolve_effective_pen_or_pick_with_io(
            &store, &stale_cfg, None, true, false, None, &mut io_stale,
        )
        .expect_err("stale default_pen must fail closed");
        assert!(
            err_stale.to_string().contains("no longer present"),
            "{err_stale}"
        );
        assert!(io_stale.prompts.is_empty());

        // 9. `--password-file -` disables interactive picker so stdin is never stolen.
        let mut io_pw_stdin = ScriptedIo::new_interactive([Some("1\n")]);
        let err_pw = resolve_effective_pen_or_pick_with_io(
            &store,
            &empty_cfg,
            None,
            true,
            false,
            Some(Path::new("-")),
            &mut io_pw_stdin,
        )
        .expect_err("--password-file - must fail closed");
        assert!(
            err_pw.to_string().contains("multiple active pens"),
            "{err_pw}"
        );
        assert!(io_pw_stdin.prompts.is_empty());

        // 10. `allow_multi_default = false` (e.g., kick) remains strictly fail-closed.
        let mut io_strict = ScriptedIo::new_interactive([Some("1\n")]);
        let err_strict = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, false, false, None, &mut io_strict,
        )
        .expect_err("allow_multi_default=false must fail closed");
        assert!(
            err_strict.to_string().contains("pass --pen <slug> explicitly"),
            "{err_strict}"
        );
        assert!(io_strict.prompts.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
