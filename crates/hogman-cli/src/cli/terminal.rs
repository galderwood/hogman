//! Pure-Rust (`#![forbid(unsafe_code)]`) terminal input/display helpers:
//! - OS hostname discovery sanitized for `DirectorySnapshot` `device_name`
//! - Re-exports the `hogman-tui` raw-mode secret prompt engine (`read_password_no_echo`,
//!   `read_structured_secret_line_masked`, etc.)
//! - Defensive display sanitization for terminal output.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::bail;
use zeroize::Zeroizing;

pub use hogman_tui::secret_prompt::{
    MAX_SECRET_LINE_BYTES, read_bounded_secret_line, read_password_no_echo,
    read_structured_secret_line_masked, read_structured_secret_line_masked_sync,
};

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    DefaultDeviceNameProposal, MAX_DEVICE_NAME_LEN, RESERVED_OWN_DEVICE_HANDLE,
    normalize_and_validate_device_name, normalize_member_handle, normalize_member_handle_for_write,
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

pub use hogman_client_core::sanitize_cli_display;

/// Deterministic scripted implementation of [`ApprovePromptIo`] for unit and integration tests.
///
/// Compiled strictly under `#[cfg(any(test, feature = "test-support"))]`; never included in
/// normal production `--bins --lib` builds.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct ScriptedIo {
    replies: std::collections::VecDeque<Option<String>>,
    prompts: String,
    outputs: String,
    interactive: bool,
    stdout_tty: bool,
    prompt_tty: bool,
    stderr_tty: bool,
    stdout_color: bool,
    stderr_color: bool,
}

#[cfg(any(test, feature = "test-support"))]
impl ScriptedIo {
    /// Creates a non-interactive scripted I/O harness (`is_interactive() == false`) yielding the
    /// provided reply lines in order (followed by EOF).
    pub fn non_interactive<I, S>(replies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            replies: replies.into_iter().map(|s| Some(s.into())).collect(),
            prompts: String::new(),
            outputs: String::new(),
            interactive: false,
            stdout_tty: false,
            prompt_tty: false,
            stderr_tty: false,
            stdout_color: false,
            stderr_color: false,
        }
    }

    /// Creates an interactive TTY scripted I/O harness (`is_interactive() == true`,
    /// `is_stdout_tty() == true`, `is_prompt_tty() == true`, `is_stderr_tty() == true`) yielding
    /// the provided reply lines in order (followed by EOF).
    pub fn interactive<I, S>(replies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            replies: replies.into_iter().map(|s| Some(s.into())).collect(),
            prompts: String::new(),
            outputs: String::new(),
            interactive: true,
            stdout_tty: true,
            prompt_tty: true,
            stderr_tty: true,
            stdout_color: false,
            stderr_color: false,
        }
    }

    /// Creates a scripted I/O harness from explicit `Option<String>` replies (allowing mid-stream
    /// `None` EOF markers).
    pub fn from_replies<I>(replies: I, interactive: bool) -> Self
    where
        I: IntoIterator<Item = Option<String>>,
    {
        Self {
            replies: replies.into_iter().collect(),
            prompts: String::new(),
            outputs: String::new(),
            interactive,
            stdout_tty: interactive,
            prompt_tty: interactive,
            stderr_tty: interactive,
            stdout_color: false,
            stderr_color: false,
        }
    }

    /// Overrides the TTY flags reported by [`ApprovePromptIo`].
    pub fn with_tty(mut self, interactive: bool, prompt_tty: bool, stderr_tty: bool) -> Self {
        self.interactive = interactive;
        self.stdout_tty = interactive;
        self.prompt_tty = prompt_tty;
        self.stderr_tty = stderr_tty;
        self
    }

    /// Overrides whether stdout is reported as a live TTY (e.g. `false` for piped stdout).
    pub fn with_stdout_tty(mut self, stdout_tty: bool) -> Self {
        self.stdout_tty = stdout_tty;
        self
    }

    /// Overrides the stdout/stderr ANSI color flags reported by [`ApprovePromptIo`].
    pub fn with_color(mut self, stdout_color: bool, stderr_color: bool) -> Self {
        self.stdout_color = stdout_color;
        self.stderr_color = stderr_color;
        self
    }

    /// Returns all prompt text written via [`ApprovePromptIo::write_prompt`].
    pub fn prompts(&self) -> &str {
        &self.prompts
    }

    /// Returns all output text written via [`ApprovePromptIo::write_output`].
    pub fn outputs(&self) -> &str {
        &self.outputs
    }

    /// Returns concatenated prompt and output text.
    pub fn combined_output(&self) -> String {
        format!("{}{}", self.prompts, self.outputs)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ApprovePromptIo for ScriptedIo {
    fn is_interactive(&self) -> bool {
        self.interactive
    }

    fn is_stdout_tty(&self) -> bool {
        self.stdout_tty
    }

    fn is_prompt_tty(&self) -> bool {
        self.prompt_tty
    }

    fn is_stderr_tty(&self) -> bool {
        self.stderr_tty
    }

    fn use_stdout_color(&self) -> bool {
        self.stdout_color
    }

    fn use_stderr_color(&self) -> bool {
        self.stderr_color
    }

    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        self.prompts.push_str(text);
        Ok(())
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        Ok(self.replies.pop_front().flatten())
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.outputs.push_str(text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scripted_io_constructors_tty_flags_and_capture() {
        let mut non_tty = ScriptedIo::non_interactive(["yes\n"]);
        assert!(!non_tty.is_interactive());
        assert!(!non_tty.is_prompt_tty());
        assert!(!non_tty.is_stderr_tty());
        non_tty.write_prompt("Confirm? ").unwrap();
        non_tty.write_output("done\n").unwrap();
        assert_eq!(non_tty.read_line().unwrap().as_deref(), Some("yes\n"));
        assert_eq!(non_tty.read_line().unwrap(), None);
        assert_eq!(non_tty.prompts(), "Confirm? ");
        assert_eq!(non_tty.outputs(), "done\n");

        let custom = ScriptedIo::interactive(["ok\n"]).with_tty(true, false, true);
        assert!(custom.is_interactive());
        assert!(!custom.is_prompt_tty());
        assert!(custom.is_stderr_tty());
    }

    #[test]
    fn prompt_handle_with_default_io_handles_default_override_invalid_and_none() {
        // Enter accepts valid default.
        let mut io_accept = ScriptedIo::non_interactive(["\n"]);
        let got = prompt_handle_with_default_io(Some("Alice"), &mut io_accept)
            .expect("empty enter accepts default");
        assert_eq!(got, "alice");
        assert_eq!(io_accept.prompts(), "Your handle [Alice]: ");

        // Explicit input overrides default.
        let mut io_override = ScriptedIo::non_interactive(["  Bob_1 \r\n"]);
        let got = prompt_handle_with_default_io(Some("alice"), &mut io_override)
            .expect("explicit input overrides default");
        assert_eq!(got, "bob_1");
        assert_eq!(io_override.prompts(), "Your handle [alice]: ");

        // Control chars in default are escaped in prompt.
        let mut io_escape = ScriptedIo::non_interactive(["carol\n"]);
        let got = prompt_handle_with_default_io(Some("a\x1b[31m"), &mut io_escape)
            .expect("valid override succeeds");
        assert_eq!(got, "carol");
        assert!(!io_escape.prompts().contains('\x1b'));
        assert!(io_escape.prompts().contains("\\u{1b}"));

        // Invalid default fails closed on empty Enter.
        let mut io_invalid = ScriptedIo::non_interactive(["\n"]);
        let err = prompt_handle_with_default_io(Some("bad handle!"), &mut io_invalid)
            .expect_err("invalid default must fail closed on empty enter");
        assert!(err.to_string().contains("member handle"));

        // `None` preserves exact existing `"Your handle: "` prompt.
        let mut io_none = ScriptedIo::non_interactive(["dana\n"]);
        let got = prompt_handle_with_default_io(None, &mut io_none).expect("none prompt succeeds");
        assert_eq!(got, "dana");
        assert_eq!(io_none.prompts(), "Your handle: ");

        // Empty Enter with `None` fails closed.
        let mut io_none_empty = ScriptedIo::non_interactive(["\n"]);
        assert!(prompt_handle_with_default_io(None, &mut io_none_empty).is_err());

        // `prompt_handle_with_io` keeps exact existing behavior.
        let mut io_delegate = ScriptedIo::non_interactive(["eve\n"]);
        let got = prompt_handle_with_io(&mut io_delegate).expect("delegate succeeds");
        assert_eq!(got, "eve");
        assert_eq!(io_delegate.prompts(), "Your handle: ");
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
        let mut io_num = ScriptedIo::interactive(["2\n"]);
        let picked_num = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_num,
        )
        .expect("number selection succeeds");
        assert_eq!(picked_num.pen, "beta");
        assert!(!picked_num.implicit);
        assert!(io_num.prompts().contains("1) alpha\n"), "{}", io_num.prompts());
        assert!(io_num.prompts().contains("2) beta\n"), "{}", io_num.prompts());
        assert!(
            io_num
                .prompts()
                .contains("Select pen [1-2, or Enter to cancel]: "),
            "{}",
            io_num.prompts()
        );

        // 2. Pick by exact slug.
        let mut io_slug = ScriptedIo::interactive(["alpha\n"]);
        let picked_slug = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_slug,
        )
        .expect("exact slug selection succeeds");
        assert_eq!(picked_slug.pen, "alpha");
        assert!(!picked_slug.implicit);

        // 3. Empty Enter cancels.
        let mut io_enter = ScriptedIo::interactive(["\n"]);
        let err_enter = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_enter,
        )
        .expect_err("empty enter cancels");
        assert!(err_enter.to_string().contains("canceled"), "{err_enter}");

        // 4. EOF cancels.
        let mut io_eof = ScriptedIo::from_replies([None], true);
        let err_eof = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_eof,
        )
        .expect_err("EOF cancels");
        assert!(err_eof.to_string().contains("canceled"), "{err_eof}");

        // 5. Invalid selection fails closed.
        for bad in ["0\n", "3\n", "gamma\n"] {
            let mut io_bad = ScriptedIo::interactive([bad]);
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
        let mut io_non_tty = ScriptedIo::non_interactive(["1\n"]);
        let err_non_tty = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, false, None, &mut io_non_tty,
        )
        .expect_err("non-TTY must fail closed");
        assert!(
            err_non_tty.to_string().contains("multiple active pens"),
            "{err_non_tty}"
        );
        assert!(io_non_tty.prompts().is_empty());

        // 7. `--json` remains strictly fail-closed without prompting.
        let mut io_json = ScriptedIo::interactive(["1\n"]);
        let err_json = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, true, true, None, &mut io_json,
        )
        .expect_err("--json must fail closed");
        assert!(
            err_json.to_string().contains("multiple active pens"),
            "{err_json}"
        );
        assert!(io_json.prompts().is_empty());

        // 8. Stale `config.default_pen` fails closed (never silently prompts over stale config).
        let stale_cfg = HogmanConfig {
            default_pen: Some("deleted-pen".to_owned()),
            ..Default::default()
        };
        let mut io_stale = ScriptedIo::interactive(["1\n"]);
        let err_stale = resolve_effective_pen_or_pick_with_io(
            &store, &stale_cfg, None, true, false, None, &mut io_stale,
        )
        .expect_err("stale default_pen must fail closed");
        assert!(
            err_stale.to_string().contains("no longer present"),
            "{err_stale}"
        );
        assert!(io_stale.prompts().is_empty());

        // 9. `--password-file -` disables interactive picker so stdin is never stolen.
        let mut io_pw_stdin = ScriptedIo::interactive(["1\n"]);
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
        assert!(io_pw_stdin.prompts().is_empty());

        // 10. `allow_multi_default = false` (e.g., kick) remains strictly fail-closed.
        let mut io_strict = ScriptedIo::interactive(["1\n"]);
        let err_strict = resolve_effective_pen_or_pick_with_io(
            &store, &empty_cfg, None, false, false, None, &mut io_strict,
        )
        .expect_err("allow_multi_default=false must fail closed");
        assert!(
            err_strict.to_string().contains("pass --pen <slug> explicitly"),
            "{err_strict}"
        );
        assert!(io_strict.prompts().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
