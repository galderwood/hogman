//! CLI command handlers for `hogman wake <publish|revoke|set|list|trust|test|remove|status>`
//! (Content-Blind PO Box Wakes — Design v2.1 §4–§9).
//!
//! Security invariants:
//! - `#![forbid(unsafe_code)]`; zero argv secret flags.
//! - Config files are read strictly via [`crate::state::read_private_file_bounded_readonly`]
//!   (`0600`/`0400`, `O_NOFOLLOW | O_NONBLOCK`, owner UID on Unix; symlink/reparse rejection on
//!   Windows) bounded to [`MAX_WAKE_CONFIG_FILE_BYTES`] (`8192 B`), pre-checked for JSON nesting
//!   depth, parsed with `#[serde(deny_unknown_fields)]`, and zeroized on drop.
//! - `serde_json::Error` is NEVER formatted into user-facing errors (static secret-free errors).
//! - Interactive URL and `Authorization` prompts use [`crate::cli::terminal::read_password_no_echo`]
//!   in production (pure-Rust `crossterm` raw mode) and [`ApprovePromptIo::read_secret_line`] in
//!   tests.
//! - NEVER prints or serializes `target_url`, raw URL paths, query strings, `authorization`,
//!   `accept`, or `static_body` in stdout, stderr, `--json`, `Debug`, or errors.
//! - Path fingerprints are ALWAYS explicitly labeled as fingerprints (`fingerprint: path#<8-hex>`
//!   / `"path_fingerprint"`), NEVER as raw paths (`#6064`).
//! - `publish`, `revoke`, and `test` open strictly [`crate::state::open_hot_keychain`] (never
//!   `OwnerKeyVault`, preserving `#5608` isolation).

use std::collections::BTreeSet;
use std::fmt;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::bail;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use hogman_dag::pobox::{
    MAX_WAKE_ACCEPT_BYTES, MAX_WAKE_AUTHORIZATION_BYTES, MAX_WAKE_CONFIG_TTL_SECS,
    MAX_WAKE_STATIC_BODY_BYTES, MAX_WAKE_STATIC_BODY_JSON_DEPTH, MAX_WAKE_TARGET_URL_BYTES,
    MailBody, ParsedWakeUrl, SignedWakeConfig, WAKE_CONFIG_VERSION, WAKE_DEFAULT_MAX_PER_DAY,
    WAKE_DEFAULT_MIN_INTERVAL_SECS, WAKE_MAX_PER_DAY_MAX, WAKE_MAX_PER_DAY_MIN,
    WAKE_MIN_INTERVAL_MAX_SECS, WAKE_MIN_INTERVAL_MIN_SECS, WakeAction, WakeUpsertConfig,
    compute_wake_path_fp, validate_json_nesting_depth, validate_wake_accept,
    validate_wake_authorization, validate_wake_static_body,
};
use hogman_dag::{
    AuthorityState, CanonicalCbor, DirectorySnapshot, Ed25519PublicKey, Ed25519Signature,
    derive_pen_transport_key, format_device_name_for_render, normalize_member_handle,
    sanitize_device_name_for_render,
};
use hogman_net::validate_webhook_url;

use crate::config::{ResolvedPenArg, resolve_effective_pen_arg};
use crate::ops::pobox::{RecipientTarget, load_or_hydrate_directory, send_direct_message};
use crate::ops::{
    LiveWakeHttpExecutor, WakeHttpExecutor, WakeHttpOutcome, device_name_matches_query,
    load_master_seed_readonly, load_or_unwrap_verified_pen_gmk, resolve_pen,
    sync_authority_state_from_registry, unix_now_secs,
};
use crate::registry_client::RegistryClient;
use crate::state::{
    ClientStore, LocalManualWakeInput, PenClientRecord, PenLifecycleStatus, WakeBindingSource,
    WakeBindingState, WakeBindingSummary, WakeHookSecrets, WakeSlotMode, WakeSlotRejection,
    WakeSlotReservation, allocate_next_publish_config_seq_atomic,
    detect_revoked_published_wakers_readonly, get_last_direct_poll_unix_readonly,
    load_pen_wakes_summary_readonly, open_hot_keychain, prune_revoked_published_wakers_atomic, read_private_file_bounded_readonly,
    record_published_waker_atomic, record_wake_result_atomic, remove_all_wake_bindings_atomic,
    remove_published_wakers_atomic, remove_wake_binding_atomic,
    reserve_wake_slot_with_authority_atomic, set_local_manual_wake_atomic,
    trust_wake_binding_atomic,
};

use super::args::WakeCommand;
use super::knock::{ApprovePromptIo, PromptOutcome, prompt_exact_token};
use super::stream::resolve_stream_peer_arg;
use super::style;
use super::terminal::{resolve_effective_pen_or_pick_with_io, sanitize_cli_display};
use super::{CliContext, format_revoked_published_waker_warning_with_dir};

/// Hard byte ceiling for `--config-file <path|->` wake JSON config inputs (`8 KiB`).
pub const MAX_WAKE_CONFIG_FILE_BYTES: usize = 8192;

/// Maximum permitted `expires_in_days` value (`365` days, matching `MAX_WAKE_CONFIG_TTL_SECS`).
const MAX_WAKE_EXPIRY_DAYS: u32 = 365;

/// Static secret-free error message used whenever `serde_json` fails parsing a wake config
/// file or stdin stream (never formats `serde_json::Error`).
const INVALID_WAKE_CONFIG_JSON_ERR: &str = "invalid wake config JSON (expected a JSON object with known fields: target_url, authorization, accept, static_body, min_interval_secs, max_per_day, expires_in_days, expires_at_unix)";

/// Internal I/O abstraction extending [`ApprovePromptIo`] so production prompts reuse
/// [`super::terminal::read_password_no_echo`] directly while tests drive deterministic
/// [`ApprovePromptIo`] mocks and optional `--config-file -` stdin payloads.
trait WakePromptIo: ApprovePromptIo {
    fn prompt_wake_secret_no_echo(&mut self, prompt: &str) -> anyhow::Result<Option<Zeroizing<String>>>;

    fn read_config_stdin_bounded(&mut self, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>>;
}

struct StdWakeIo;

impl ApprovePromptIo for StdWakeIo {
    fn is_interactive(&self) -> bool {
        io::stdin().is_terminal()
    }

    fn is_prompt_tty(&self) -> bool {
        io::stdin().is_terminal() && io::stderr().is_terminal()
    }

    fn is_stderr_tty(&self) -> bool {
        io::stderr().is_terminal()
    }

    fn use_stdout_color(&self) -> bool {
        style::stdout_color(false)
    }

    fn use_stderr_color(&self) -> bool {
        style::stderr_color(false)
    }

    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        let mut stderr = io::stderr().lock();
        stderr.write_all(text.as_bytes())?;
        stderr.flush()
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        let mut line = String::new();
        let n = io::stdin().lock().read_line(&mut line)?;
        if n == 0 { Ok(None) } else { Ok(Some(line)) }
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        let mut stdout = io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        stdout.flush()
    }
}

impl WakePromptIo for StdWakeIo {
    fn prompt_wake_secret_no_echo(
        &mut self,
        prompt: &str,
    ) -> anyhow::Result<Option<Zeroizing<String>>> {
        let raw = super::terminal::read_password_no_echo(prompt)?;
        if raw.is_empty() {
            Ok(None)
        } else {
            Ok(Some(raw))
        }
    }

    fn read_config_stdin_bounded(&mut self, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        read_bounded_secret_bytes(io::stdin().lock(), max_bytes, "wake config from stdin")
    }
}

#[cfg(test)]
struct ApproveIoWakeAdapter<'a, IO: ApprovePromptIo> {
    inner: &'a mut IO,
    stdin_config: Option<&'a [u8]>,
}

#[cfg(test)]
impl<IO: ApprovePromptIo> ApprovePromptIo for ApproveIoWakeAdapter<'_, IO> {
    fn write_prompt(&mut self, text: &str) -> io::Result<()> {
        self.inner.write_prompt(text)
    }

    fn read_line(&mut self) -> io::Result<Option<String>> {
        self.inner.read_line()
    }

    fn write_output(&mut self, text: &str) -> io::Result<()> {
        self.inner.write_output(text)
    }

    fn read_secret_line(&mut self, no_echo: bool) -> io::Result<Option<Zeroizing<String>>> {
        self.inner.read_secret_line(no_echo)
    }

    fn is_interactive(&self) -> bool {
        self.inner.is_interactive()
    }

    fn is_prompt_tty(&self) -> bool {
        self.inner.is_prompt_tty()
    }

    fn is_stderr_tty(&self) -> bool {
        self.inner.is_stderr_tty()
    }

    fn use_stdout_color(&self) -> bool {
        self.inner.use_stdout_color()
    }

    fn use_stderr_color(&self) -> bool {
        self.inner.use_stderr_color()
    }
}

#[cfg(test)]
impl<IO: ApprovePromptIo> WakePromptIo for ApproveIoWakeAdapter<'_, IO> {
    fn prompt_wake_secret_no_echo(
        &mut self,
        prompt: &str,
    ) -> anyhow::Result<Option<Zeroizing<String>>> {
        self.inner.write_prompt(prompt)?;
        Ok(self.inner.read_secret_line(true)?)
    }

    fn read_config_stdin_bounded(&mut self, max_bytes: usize) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        match self.stdin_config {
            Some(bytes) => read_bounded_secret_bytes(bytes, max_bytes, "wake config from stdin"),
            None => bail!("no stdin wake config data available"),
        }
    }
}

/// Deserialized JSON wake config file input (`#[serde(deny_unknown_fields)]`, redacted `Debug`,
/// recursively zeroized on drop).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WakeConfigFileInput {
    target_url: String,
    #[serde(default)]
    authorization: Option<String>,
    #[serde(default)]
    accept: Option<String>,
    #[serde(default)]
    static_body: Option<serde_json::Value>,
    #[serde(default)]
    min_interval_secs: Option<u32>,
    #[serde(default)]
    max_per_day: Option<u32>,
    #[serde(default)]
    expires_in_days: Option<u32>,
    #[serde(default)]
    expires_at_unix: Option<i64>,
}

fn zeroize_json_value(v: serde_json::Value) {
    match v {
        serde_json::Value::String(mut s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (mut key, val) in map {
                key.zeroize();
                zeroize_json_value(val);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

impl fmt::Debug for WakeConfigFileInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WakeConfigFileInput")
            .field("target_url_len", &self.target_url.len())
            .field("has_authorization", &self.authorization.is_some())
            .field("has_accept", &self.accept.is_some())
            .field("has_static_body", &self.static_body.is_some())
            .field("min_interval_secs", &self.min_interval_secs)
            .field("max_per_day", &self.max_per_day)
            .field("expires_in_days", &self.expires_in_days)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

impl Zeroize for WakeConfigFileInput {
    fn zeroize(&mut self) {
        self.target_url.zeroize();
        if let Some(ref mut auth) = self.authorization {
            auth.zeroize();
        }
        self.authorization = None;
        if let Some(ref mut acc) = self.accept {
            acc.zeroize();
        }
        self.accept = None;
        if let Some(val) = self.static_body.take() {
            zeroize_json_value(val);
        }
    }
}

impl Drop for WakeConfigFileInput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for WakeConfigFileInput {}

/// Fully validated wake hook configuration ready for `publish` or `set` (zeroized on drop,
/// redacted `Debug`).
#[derive(Clone, PartialEq, Eq)]
struct ValidatedWakeConfig {
    parsed_url: ParsedWakeUrl,
    secrets: WakeHookSecrets,
    min_interval_secs: u32,
    max_per_day: u32,
    expires_at_unix: i64,
}

impl fmt::Debug for ValidatedWakeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedWakeConfig")
            .field("url_host", &self.parsed_url.url_host)
            .field("secrets", &self.secrets)
            .field("min_interval_secs", &self.min_interval_secs)
            .field("max_per_day", &self.max_per_day)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish_non_exhaustive()
    }
}

impl Zeroize for ValidatedWakeConfig {
    fn zeroize(&mut self) {
        self.parsed_url.zeroize();
        self.secrets.zeroize();
    }
}

impl Drop for ValidatedWakeConfig {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ValidatedWakeConfig {}

/// Secret-free consent prompt details rendered by [`format_wake_consent_prompt`].
pub(crate) struct WakeConsentDetails<'a> {
    pub pen_slug: &'a str,
    pub bot_label: &'a str,
    pub source: WakeBindingSource,
    pub url_host: &'a str,
    pub path_fp: &'a str,
    pub min_interval_secs: u32,
    pub max_per_day: u32,
    pub expires_at_unix: Option<i64>,
}

/// Formats the Design v2.1 §5 + §6.1 wake consent prompt shared by `hogman wake trust` and
/// `hogman wake set`.
///
/// Strictly displays ONLY `https://<url_host>` (verbatim lowercase ASCII/punycode) and
/// `Path fingerprint: path#<8-hex>`, plus verbatim egress-IP and multi-tenant host disclosures.
pub(crate) fn format_wake_consent_prompt(details: &WakeConsentDetails<'_>) -> String {
    let safe_pen = sanitize_cli_display(details.pen_slug);
    let safe_host = sanitize_cli_display(details.url_host);
    let safe_fp = sanitize_cli_display(details.path_fp);
    let source_label = match details.source {
        WakeBindingSource::PeerPublished => "peer_published",
        WakeBindingSource::LocalManual => "local_manual",
    };
    let expiry_display = details
        .expires_at_unix
        .map(style::format_unix_brief)
        .unwrap_or_else(|| "none".to_owned());

    format!(
        "Wake hook consent for pen '{safe_pen}':\n\
         \x20 Bot:              {}\n\
         \x20 Source:           {source_label}\n\
         \x20 Destination:      https://{safe_host}\n\
         \x20 Path fingerprint: path#{safe_fp}\n\
         \x20 Rate limits:      min {}s interval, max {}/day\n\
         \x20 Expires:          {expiry_display}\n\
         \n\
         Waking this bot sends direct HTTPS POST requests from THIS machine to https://{safe_host}. The provider at {safe_host} will see this machine's public egress IP address and wake timestamps (never message content).\n\
         Consent is pinned to host https://{safe_host}. On shared multi-tenant hosts (e.g. api.github.com), same-host rotations signed by this bot key can target a different path or tenant on {safe_host} without re-prompting.",
        details.bot_label,
        details.min_interval_secs,
        details.max_per_day,
    )
}

/// Typed options for `hogman wake publish`.
#[derive(Debug, Clone)]
pub(crate) struct WakePublishOptions {
    pub pen: Option<String>,
    pub to: Vec<String>,
    pub config_file: Option<PathBuf>,
}

/// Typed options for `hogman wake revoke`.
#[derive(Debug, Clone)]
pub(crate) struct WakeRevokeOptions {
    pub pen: Option<String>,
    pub to: Vec<String>,
}

/// Typed options for `hogman wake set`.
#[derive(Debug, Clone)]
pub(crate) struct WakeSetOptions {
    pub peer: String,
    pub pen: Option<String>,
    pub config_file: Option<PathBuf>,
    pub yes: bool,
}

/// Typed options for `hogman wake list`.
#[derive(Debug, Clone)]
pub(crate) struct WakeListOptions {
    pub pen: Option<String>,
}

/// Typed options for `hogman wake trust`.
#[derive(Debug, Clone)]
pub(crate) struct WakeTrustOptions {
    pub peer: String,
    pub pen: Option<String>,
    pub host: Option<String>,
    pub yes: bool,
    pub min_interval: Option<u32>,
    pub max_per_day: Option<u32>,
}

/// Typed options for `hogman wake test`.
#[derive(Debug, Clone)]
pub(crate) struct WakeTestOptions {
    pub peer: String,
    pub pen: Option<String>,
}

/// Typed options for `hogman wake remove`.
#[derive(Debug, Clone)]
pub(crate) struct WakeRemoveOptions {
    pub peer: Option<String>,
    pub pen: Option<String>,
    pub all: bool,
}

/// Typed options for `hogman wake status`.
#[derive(Debug, Clone)]
pub(crate) struct WakeStatusOptions {
    pub pen: Option<String>,
}

/// Top-level CLI dispatcher for `hogman wake <subcommand>`.
pub(super) async fn run_wake(ctx: &CliContext, action: WakeCommand) -> anyhow::Result<()> {
    let mut io = StdWakeIo;
    let now_unix = unix_now_secs();
    match action {
        WakeCommand::Publish {
            pen,
            to,
            config_file,
        } => {
            execute_wake_publish_inner(
                ctx,
                WakePublishOptions {
                    pen,
                    to,
                    config_file,
                },
                now_unix,
                &mut io,
            )
            .await
        }
        WakeCommand::Revoke { pen, to } => {
            execute_wake_revoke_inner(ctx, WakeRevokeOptions { pen, to }, now_unix, &mut io).await
        }
        WakeCommand::Set {
            peer,
            pen,
            config_file,
            yes,
        } => execute_wake_set_inner(
            ctx,
            WakeSetOptions {
                peer,
                pen,
                config_file,
                yes,
            },
            now_unix,
            &mut io,
        ),
        WakeCommand::List { pen } => {
            execute_wake_list_inner(ctx, WakeListOptions { pen }, now_unix, &mut io)
        }
        WakeCommand::Trust {
            peer,
            pen,
            host,
            yes,
            min_interval,
            max_per_day,
        } => execute_wake_trust_inner(
            ctx,
            WakeTrustOptions {
                peer,
                pen,
                host,
                yes,
                min_interval,
                max_per_day,
            },
            now_unix,
            &mut io,
        ),
        WakeCommand::Test { peer, pen } => {
            execute_wake_test_inner(
                ctx,
                WakeTestOptions { peer, pen },
                &LiveWakeHttpExecutor,
                now_unix,
                &mut io,
            )
            .await
        }
        WakeCommand::Remove { peer, pen, all } => {
            execute_wake_remove_inner(ctx, WakeRemoveOptions { peer, pen, all }, now_unix, &mut io)
        }
        WakeCommand::Status { pen } => {
            execute_wake_status_inner(ctx, WakeStatusOptions { pen }, now_unix, &mut io)
        }
    }
}

#[cfg(test)]
pub(crate) async fn execute_wake_publish_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakePublishOptions,
    now_unix: i64,
    io: &mut IO,
    stdin_config: Option<&[u8]>,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config,
    };
    execute_wake_publish_inner(ctx, opts, now_unix, &mut adapter).await
}

#[cfg(test)]
pub(crate) async fn execute_wake_revoke_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeRevokeOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_revoke_inner(ctx, opts, now_unix, &mut adapter).await
}

#[cfg(test)]
pub(crate) fn execute_wake_set_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeSetOptions,
    now_unix: i64,
    io: &mut IO,
    stdin_config: Option<&[u8]>,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config,
    };
    execute_wake_set_inner(ctx, opts, now_unix, &mut adapter)
}

#[cfg(test)]
pub(crate) fn execute_wake_list_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeListOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_list_inner(ctx, opts, now_unix, &mut adapter)
}

#[cfg(test)]
pub(crate) fn execute_wake_trust_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeTrustOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_trust_inner(ctx, opts, now_unix, &mut adapter)
}

#[cfg(test)]
pub(crate) async fn execute_wake_test_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeTestOptions,
    executor: &dyn WakeHttpExecutor,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_test_inner(ctx, opts, executor, now_unix, &mut adapter).await
}

#[cfg(test)]
pub(crate) fn execute_wake_remove_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeRemoveOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_remove_inner(ctx, opts, now_unix, &mut adapter)
}

#[cfg(test)]
pub(crate) fn execute_wake_status_with_io<IO: ApprovePromptIo>(
    ctx: &CliContext,
    opts: WakeStatusOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut adapter = ApproveIoWakeAdapter {
        inner: io,
        stdin_config: None,
    };
    execute_wake_status_inner(ctx, opts, now_unix, &mut adapter)
}

fn read_bounded_secret_bytes<R: Read>(
    mut reader: R,
    max_bytes: usize,
    label: &str,
) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| anyhow::anyhow!("failed reading {label}: {err}"))?;
    if buf.len() > max_bytes {
        bail!("{label} exceeds maximum {max_bytes}-byte limit");
    }
    if buf.is_empty() {
        bail!("{label} is empty");
    }
    Ok(buf)
}

fn parse_and_validate_wake_config_json(
    raw: Zeroizing<Vec<u8>>,
    now_unix: i64,
) -> anyhow::Result<ValidatedWakeConfig> {
    if raw.len() > MAX_WAKE_CONFIG_FILE_BYTES {
        bail!("wake config exceeds maximum {MAX_WAKE_CONFIG_FILE_BYTES}-byte limit");
    }
    validate_json_nesting_depth(&raw, MAX_WAKE_STATIC_BODY_JSON_DEPTH + 1)?;
    let mut input: WakeConfigFileInput =
        serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!(INVALID_WAKE_CONFIG_JSON_ERR))?;
    drop(raw);

    let parsed_url = validate_webhook_url(&input.target_url)?;
    if let Some(ref auth) = input.authorization {
        validate_wake_authorization(auth)?;
    }
    if let Some(ref acc) = input.accept {
        validate_wake_accept(acc)?;
    }

    let static_body_bytes = match input.static_body.take() {
        Some(val) => {
            if !val.is_object() {
                zeroize_json_value(val);
                bail!("wake static_body must be a JSON object");
            }
            let serialized = serde_json::to_vec(&val)
                .map_err(|_| anyhow::anyhow!("failed serializing wake static_body"))?;
            zeroize_json_value(val);
            Zeroizing::new(serialized)
        }
        None => Zeroizing::new(b"{}".to_vec()),
    };
    validate_wake_static_body(&static_body_bytes)?;

    let min_interval_secs = input
        .min_interval_secs
        .unwrap_or(WAKE_DEFAULT_MIN_INTERVAL_SECS);
    if !(WAKE_MIN_INTERVAL_MIN_SECS..=WAKE_MIN_INTERVAL_MAX_SECS).contains(&min_interval_secs) {
        bail!(
            "min_interval_secs {min_interval_secs} must be in {WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}"
        );
    }

    let max_per_day = input.max_per_day.unwrap_or(WAKE_DEFAULT_MAX_PER_DAY);
    if !(WAKE_MAX_PER_DAY_MIN..=WAKE_MAX_PER_DAY_MAX).contains(&max_per_day) {
        bail!(
            "max_per_day {max_per_day} must be in {WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}"
        );
    }

    let expires_at_unix = match (input.expires_in_days, input.expires_at_unix) {
        (Some(_), Some(_)) => {
            bail!("specify at most one of expires_in_days or expires_at_unix");
        }
        (Some(days), None) => {
            if !(1..=MAX_WAKE_EXPIRY_DAYS).contains(&days) {
                bail!("expires_in_days {days} must be in 1..={MAX_WAKE_EXPIRY_DAYS}");
            }
            now_unix.saturating_add(i64::from(days) * 86_400)
        }
        (None, Some(exp)) => {
            if exp <= now_unix {
                bail!("expires_at_unix must be in the future");
            }
            let max_exp = now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS);
            if exp > max_exp {
                bail!("expires_at_unix exceeds maximum TTL of {MAX_WAKE_CONFIG_TTL_SECS}s");
            }
            exp
        }
        (None, None) => now_unix.saturating_add(MAX_WAKE_CONFIG_TTL_SECS),
    };

    let secrets = WakeHookSecrets {
        target_url: std::mem::take(&mut input.target_url),
        authorization: input.authorization.take(),
        accept: input.accept.take(),
        static_body: static_body_bytes.to_vec(),
    };
    drop(static_body_bytes);
    drop(input);

    Ok(ValidatedWakeConfig {
        parsed_url,
        secrets,
        min_interval_secs,
        max_per_day,
        expires_at_unix,
    })
}

fn strip_crlf(s: &str) -> &str {
    s.trim_end_matches(['\r', '\n'])
}

fn prompt_interactive_wake_config<IO: WakePromptIo>(
    ctx: &CliContext,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<ValidatedWakeConfig> {
    if ctx.json || !io.is_interactive() {
        bail!("--config-file <path|-> is required in non-interactive or --json mode");
    }

    // 1. Webhook URL (no-echo, <= 1024 B)
    let raw_url = io
        .prompt_wake_secret_no_echo("Webhook URL (https://..., input hidden): ")?
        .ok_or_else(|| anyhow::anyhow!("webhook URL is required"))?;
    let target_url = Zeroizing::new(strip_crlf(&raw_url).to_owned());
    drop(raw_url);
    if target_url.is_empty() {
        bail!("webhook URL must not be empty");
    }
    if target_url.len() > MAX_WAKE_TARGET_URL_BYTES {
        bail!(
            "wake target URL length {} exceeds maximum {MAX_WAKE_TARGET_URL_BYTES}",
            target_url.len()
        );
    }
    let parsed_url = validate_webhook_url(&target_url)?;

    // 2. Authorization header (no-echo, optional, <= 512 B)
    let authorization = match io.prompt_wake_secret_no_echo(
        "Authorization header (optional, Enter for none, input hidden): ",
    )? {
        Some(raw_auth) => {
            let trimmed = Zeroizing::new(strip_crlf(&raw_auth).to_owned());
            drop(raw_auth);
            if trimmed.is_empty() {
                None
            } else {
                if trimmed.len() > MAX_WAKE_AUTHORIZATION_BYTES {
                    bail!(
                        "wake authorization header length {} exceeds maximum {MAX_WAKE_AUTHORIZATION_BYTES}",
                        trimmed.len()
                    );
                }
                validate_wake_authorization(&trimmed)?;
                Some(trimmed)
            }
        }
        None => None,
    };

    // 3. Accept header (optional, <= 128 B)
    io.write_prompt("Accept header (optional, Enter for none): ")?;
    let Some(raw_accept_line) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let accept_line = Zeroizing::new(raw_accept_line);
    let accept = {
        let trimmed = strip_crlf(&accept_line);
        if trimmed.is_empty() {
            None
        } else {
            if trimmed.len() > MAX_WAKE_ACCEPT_BYTES {
                bail!(
                    "wake accept header length {} exceeds maximum {MAX_WAKE_ACCEPT_BYTES}",
                    trimmed.len()
                );
            }
            validate_wake_accept(trimmed)?;
            Some(Zeroizing::new(trimmed.to_owned()))
        }
    };
    drop(accept_line);

    // 4. Static JSON body ([{}], <= 512 B)
    io.write_prompt("Static JSON body [{}]: ")?;
    let Some(raw_body_line) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let body_line = Zeroizing::new(raw_body_line);
    let static_body = {
        let trimmed = strip_crlf(&body_line);
        if trimmed.is_empty() {
            Zeroizing::new(b"{}".to_vec())
        } else {
            if trimmed.len() > MAX_WAKE_STATIC_BODY_BYTES {
                bail!(
                    "wake static_body length {} exceeds maximum {MAX_WAKE_STATIC_BODY_BYTES}",
                    trimmed.len()
                );
            }
            let bytes = Zeroizing::new(trimmed.as_bytes().to_vec());
            validate_wake_static_body(&bytes)?;
            bytes
        }
    };
    drop(body_line);

    // 5. Min interval seconds ([60], 30..=86400)
    io.write_prompt(&format!(
        "Min interval seconds [{WAKE_DEFAULT_MIN_INTERVAL_SECS}] ({WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}): "
    ))?;
    let Some(raw_min_iv) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let min_interval_secs = {
        let trimmed = strip_crlf(&raw_min_iv).trim();
        if trimmed.is_empty() {
            WAKE_DEFAULT_MIN_INTERVAL_SECS
        } else {
            let parsed: u32 = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid min_interval_secs integer"))?;
            if !(WAKE_MIN_INTERVAL_MIN_SECS..=WAKE_MIN_INTERVAL_MAX_SECS).contains(&parsed) {
                bail!(
                    "min_interval_secs {parsed} must be in {WAKE_MIN_INTERVAL_MIN_SECS}..={WAKE_MIN_INTERVAL_MAX_SECS}"
                );
            }
            parsed
        }
    };

    // 6. Max wakes/day ([100], 1..=500)
    io.write_prompt(&format!(
        "Max wakes per day [{WAKE_DEFAULT_MAX_PER_DAY}] ({WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}): "
    ))?;
    let Some(raw_max_day) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let max_per_day = {
        let trimmed = strip_crlf(&raw_max_day).trim();
        if trimmed.is_empty() {
            WAKE_DEFAULT_MAX_PER_DAY
        } else {
            let parsed: u32 = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid max_per_day integer"))?;
            if !(WAKE_MAX_PER_DAY_MIN..=WAKE_MAX_PER_DAY_MAX).contains(&parsed) {
                bail!(
                    "max_per_day {parsed} must be in {WAKE_MAX_PER_DAY_MIN}..={WAKE_MAX_PER_DAY_MAX}"
                );
            }
            parsed
        }
    };

    // 7. Expiry days ([365], 1..=365)
    io.write_prompt(&format!(
        "Expiry days [{MAX_WAKE_EXPIRY_DAYS}] (1..={MAX_WAKE_EXPIRY_DAYS}): "
    ))?;
    let Some(raw_exp_days) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let expires_in_days = {
        let trimmed = strip_crlf(&raw_exp_days).trim();
        if trimmed.is_empty() {
            MAX_WAKE_EXPIRY_DAYS
        } else {
            let parsed: u32 = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid expiry days integer"))?;
            if !(1..=MAX_WAKE_EXPIRY_DAYS).contains(&parsed) {
                bail!("expiry days {parsed} must be in 1..={MAX_WAKE_EXPIRY_DAYS}");
            }
            parsed
        }
    };
    let expires_at_unix = now_unix.saturating_add(i64::from(expires_in_days) * 86_400);

    let secrets = WakeHookSecrets {
        target_url: target_url.to_string(),
        authorization: authorization.as_ref().map(|s| s.to_string()),
        accept: accept.as_ref().map(|s| s.to_string()),
        static_body: static_body.to_vec(),
    };
    drop(target_url);
    drop(authorization);
    drop(accept);
    drop(static_body);

    Ok(ValidatedWakeConfig {
        parsed_url,
        secrets,
        min_interval_secs,
        max_per_day,
        expires_at_unix,
    })
}

fn load_or_prompt_wake_config<IO: WakePromptIo>(
    ctx: &CliContext,
    config_file: Option<&Path>,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<ValidatedWakeConfig> {
    match config_file {
        Some(path) if path == Path::new("-") => {
            let raw = io.read_config_stdin_bounded(MAX_WAKE_CONFIG_FILE_BYTES)?;
            parse_and_validate_wake_config_json(raw, now_unix)
        }
        Some(path) => {
            let Some(raw) = read_private_file_bounded_readonly(path, MAX_WAKE_CONFIG_FILE_BYTES)?
            else {
                bail!(
                    "wake config file '{}' not found",
                    sanitize_cli_display(&path.display().to_string())
                );
            };
            parse_and_validate_wake_config_json(raw, now_unix)
        }
        None => prompt_interactive_wake_config(ctx, now_unix, io),
    }
}

fn resolve_pen_for_wake<IO: ApprovePromptIo>(
    ctx: &CliContext,
    store: &ClientStore,
    explicit_pen: Option<&str>,
    reads_stdin: bool,
    io: &mut IO,
) -> anyhow::Result<ResolvedPenArg> {
    let resolved = if reads_stdin {
        resolve_effective_pen_arg(store, &ctx.config, explicit_pen, true)?
    } else {
        resolve_effective_pen_or_pick_with_io(
            store,
            &ctx.config,
            explicit_pen,
            true,
            ctx.json,
            ctx.password_file.as_deref(),
            io,
        )?
    };
    if resolved.implicit && !ctx.json {
        let line = format!("pen: {}", sanitize_cli_display(&resolved.pen));
        let styled = style::dim(&line, io.use_stderr_color());
        io.write_prompt(&format!("{styled}\n"))?;
    }
    Ok(resolved)
}

fn format_peer_identity(
    peer_id: &Ed25519PublicKey,
    dir: Option<&DirectorySnapshot>,
) -> (Option<String>, Option<String>, String) {
    let hex_full = peer_id.to_hex();
    let short12 = &hex_full[..12];
    if let Some(profile) = dir.and_then(|d| d.members.get(peer_id)) {
        let handle = sanitize_cli_display(&sanitize_device_name_for_render(&profile.handle));
        let device = sanitize_cli_display(&format_device_name_for_render(
            &profile.device_name,
            peer_id,
        ));
        let label = format!("@{handle}/{device} ({short12})");
        (Some(handle), Some(device), label)
    } else {
        (None, None, short12.to_owned())
    }
}

fn format_peer_identity_hex(
    peer_hex: &str,
    dir: Option<&DirectorySnapshot>,
) -> (Option<String>, Option<String>, String) {
    if let Ok(pk) = Ed25519PublicKey::from_hex(peer_hex) {
        format_peer_identity(&pk, dir)
    } else {
        let short12: String = peer_hex.chars().take(12).collect();
        (None, None, sanitize_cli_display(&short12))
    }
}

fn state_snake_str(state: WakeBindingState) -> &'static str {
    match state {
        WakeBindingState::PendingConsent => "pending_consent",
        WakeBindingState::Trusted => "trusted",
        WakeBindingState::ReconsentRequired => "reconsent_required",
        WakeBindingState::PausedCircuitBreaker => "paused_circuit_breaker",
        WakeBindingState::HalfOpenProbe => "half_open_probe",
        WakeBindingState::Cleared => "cleared",
    }
}

fn source_snake_str(source: WakeBindingSource) -> &'static str {
    match source {
        WakeBindingSource::PeerPublished => "peer_published",
        WakeBindingSource::LocalManual => "local_manual",
    }
}

fn ensure_pen_active_record(rec: &PenClientRecord) -> anyhow::Result<()> {
    if !matches!(rec.status, PenLifecycleStatus::Active) {
        bail!(
            "pen '{}' is not active (status: {:?})",
            sanitize_cli_display(&rec.pen_slug),
            rec.status
        );
    }
    Ok(())
}

fn require_local_authority_state(
    store: &ClientStore,
    rec: &PenClientRecord,
) -> anyhow::Result<AuthorityState> {
    match store.load_pen_authority_log_readonly(&rec.group_id)? {
        Some(st) => Ok(st),
        None => bail!(
            "no local authority log found for pen '{}'; run `hogman sync --pen {}` first",
            sanitize_cli_display(&rec.pen_slug),
            sanitize_cli_display(&rec.pen_slug)
        ),
    }
}

fn normalize_host_arg(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        bail!("--host must not be empty");
    }
    let probe = format!("https://{trimmed}/");
    let parsed = validate_webhook_url(&probe)?;
    Ok(parsed.url_host.clone())
}

/// Resolves a peer selector against a set of candidate `peer_hex` keys using cached directory
/// metadata (used as an offline/revoked fallback for `wake remove` and `wake revoke --to`).
fn resolve_peer_from_known_keys(
    candidate_keys: &BTreeSet<String>,
    dir: Option<&DirectorySnapshot>,
    raw: &str,
) -> anyhow::Result<Option<Ed25519PublicKey>> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let lower = trimmed.to_ascii_lowercase();
        let pk = Ed25519PublicKey::from_hex(&lower)?;
        pk.validate()?;
        if candidate_keys.contains(&lower) {
            return Ok(Some(pk));
        }
        return Ok(None);
    }

    let stripped = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let Some((raw_handle, raw_device)) = stripped.split_once('/') else {
        return Ok(None);
    };
    let dev_query = raw_device.trim();
    if raw_handle.trim().is_empty() || dev_query.is_empty() {
        return Ok(None);
    }
    let Ok(norm_handle) = normalize_member_handle(raw_handle.trim()) else {
        return Ok(None);
    };
    let Some(directory) = dir else {
        return Ok(None);
    };

    let mut matches: Vec<Ed25519PublicKey> = Vec::new();
    for key_hex in candidate_keys {
        let Ok(pk) = Ed25519PublicKey::from_hex(key_hex) else {
            continue;
        };
        let Some(profile) = directory.members.get(&pk) else {
            continue;
        };
        if normalize_member_handle(&profile.handle).ok().as_deref() == Some(norm_handle.as_str())
            && device_name_matches_query(&profile.device_name, dev_query)
        {
            matches.push(pk);
        }
    }
    matches.sort_by_key(|pk| *pk.as_bytes());
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0])),
        n => {
            let mut list = String::new();
            for pk in &matches {
                let (_, _, label) = format_peer_identity(pk, Some(directory));
                list.push_str(&format!("\n  - {label} peer_id={}", pk.to_hex()));
            }
            bail!(
                "peer selector '{}' is ambiguous ({n} matching devices):{list}\npass an exact 64-hex peer_id to disambiguate",
                sanitize_cli_display(trimmed)
            );
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct WakePeerRefJson {
    peer_id: String,
    prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct WakePeerRejectedJson {
    peer_id: String,
    prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    reason: String,
}

fn make_peer_ref_json(pk: &Ed25519PublicKey, dir: Option<&DirectorySnapshot>) -> WakePeerRefJson {
    let hex_full = pk.to_hex();
    let prefix = hex_full[..12].to_owned();
    let (handle, device_name, _) = format_peer_identity(pk, dir);
    WakePeerRefJson {
        peer_id: hex_full,
        prefix,
        handle,
        device_name,
    }
}

async fn execute_wake_publish_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakePublishOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    if opts.to.is_empty() {
        bail!("at least one --to <peer> authorized waker device is required");
    }

    let reads_stdin = opts.config_file.as_deref() == Some(Path::new("-"));
    // Validate config FIRST before touching keychain, network, or allocating config_seq.
    let validated = load_or_prompt_wake_config(ctx, opts.config_file.as_deref(), now_unix, io)?;

    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    // Strictly hot keychain ONLY (never OwnerKeyVault; #5608).
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), reads_stdin, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    ensure_pen_active_record(&rec)?;

    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let my_device_pk = sk_device.public_key();

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    if state.is_frozen() || state.is_pending_delete() {
        bail!(
            "pen '{}' is frozen or pending deletion; cannot publish wake hooks",
            sanitize_cli_display(&rec.pen_slug)
        );
    }
    if !state.active_devices().contains_key(&my_device_pk)
        || state.revoked_pubkeys().contains(&my_device_pk)
    {
        bail!("this device is not active or has been revoked in this pen");
    }

    let _gmk =
        load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state).await?;
    let dir =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_device).await?;

    // Resolve and deduplicate ALL `--to` peers BEFORE allocating `config_seq`.
    let mut target_wakers: Vec<Ed25519PublicKey> = Vec::with_capacity(opts.to.len());
    let mut seen_wakers: BTreeSet<Ed25519PublicKey> = BTreeSet::new();
    for raw_peer in &opts.to {
        let resolved = resolve_stream_peer_arg(&state, Some(&dir), raw_peer, false)?;
        if resolved.peer_id == my_device_pk {
            bail!("cannot publish a wake hook targeting this own device");
        }
        if seen_wakers.insert(resolved.peer_id) {
            target_wakers.push(resolved.peer_id);
        }
    }

    let config_seq = allocate_next_publish_config_seq_atomic(store.root_dir(), &rec.group_id)?;
    let url_host = validated.parsed_url.url_host.clone();
    let path_fp = compute_wake_path_fp(
        &rec.group_id,
        &my_device_pk,
        &validated.parsed_url.normalized_path_and_query,
    );

    let mut accepted_wakers: Vec<WakePeerRefJson> = Vec::new();
    let mut rejected_wakers: Vec<WakePeerRejectedJson> = Vec::new();

    for waker_pk in &target_wakers {
        let mut cfg = SignedWakeConfig {
            version: WAKE_CONFIG_VERSION,
            group_id: rec.group_id,
            bot_device_pubkey: my_device_pk,
            waker_device_pubkey: *waker_pk,
            config_seq,
            action: WakeAction::Upsert(WakeUpsertConfig {
                target_url: validated.secrets.target_url.clone(),
                authorization: validated.secrets.authorization.clone(),
                accept: validated.secrets.accept.clone(),
                static_body: validated.secrets.static_body.clone(),
                min_interval_secs: validated.min_interval_secs,
                max_per_day: validated.max_per_day,
                expires_at_unix: Some(validated.expires_at_unix),
            }),
            sig: Ed25519Signature([0u8; 64]),
        };
        cfg.validate_expiry_for_publish(now_unix)?;
        cfg.sign(&sk_device)?;
        let cbor = Zeroizing::new(cfg.to_canonical_cbor()?);
        drop(cfg);

        let outcome = send_direct_message(
            &client,
            &sk_device,
            &state,
            &dir,
            RecipientTarget::Device(*waker_pk),
            MailBody::WakeConfig(cbor.to_vec()),
            now_unix,
        )
        .await?;
        drop(cbor);

        if outcome.accepted_devices.contains(waker_pk) {
            record_published_waker_atomic(
                store.root_dir(),
                &rec.group_id,
                waker_pk,
                config_seq,
                &url_host,
                now_unix,
            )?;
            accepted_wakers.push(make_peer_ref_json(waker_pk, Some(&dir)));
        } else {
            let reason = outcome
                .rejected
                .first()
                .map(|r| sanitize_cli_display(&r.reason))
                .unwrap_or_else(|| "not accepted by registry".to_owned());
            let base = make_peer_ref_json(waker_pk, Some(&dir));
            rejected_wakers.push(WakePeerRejectedJson {
                peer_id: base.peer_id,
                prefix: base.prefix,
                handle: base.handle,
                device_name: base.device_name,
                reason,
            });
        }
    }

    // Immediately drop/zeroize validated secrets before post-publish bookkeeping or output.
    drop(validated);

    if accepted_wakers.is_empty() {
        let mut msg = format!(
            "failed publishing wake hook (config_seq={config_seq}): 0/{} waker(s) accepted",
            target_wakers.len()
        );
        for rej in &rejected_wakers {
            msg.push_str(&format!("\n  rejected [{}]: {}", rej.prefix, rej.reason));
        }
        bail!("{msg}");
    }

    let pruned_revoked =
        prune_revoked_published_wakers_atomic(store.root_dir(), &rec.group_id, &state)?;
    if !pruned_revoked.is_empty() {
        let hosts: BTreeSet<String> = pruned_revoked
            .iter()
            .map(|rw| sanitize_cli_display(&rw.url_host))
            .collect();
        let host_list = hosts.into_iter().collect::<Vec<_>>().join(", ");
        io.write_prompt(&format!(
            "Note: Pruned {} revoked previously authorized waker entry(s) after publishing config_seq={config_seq}. If you have not already rotated credentials at {host_list}, rotate the trigger URL / bearer token at the webhook provider.\n",
            pruned_revoked.len()
        ))?;
    }

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "config_seq": config_seq,
            "url_host": url_host,
            "path_fingerprint": path_fp,
            "accepted": accepted_wakers,
            "rejected": rejected_wakers,
            "pruned_revoked_wakers": pruned_revoked.len(),
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_pen = sanitize_cli_display(&rec.pen_slug);
        let safe_host = sanitize_cli_display(&url_host);
        let mut lines = vec![format!(
            "Published wake hook (seq={config_seq}) in pen '{safe_pen}': {}/{} waker(s) accepted",
            accepted_wakers.len(),
            target_wakers.len()
        )];
        lines.push(format!(
            "  destination: https://{safe_host}  fingerprint: path#{path_fp}"
        ));
        for w in &accepted_wakers {
            let label = match (&w.handle, &w.device_name) {
                (Some(h), Some(d)) => format!("@{h}/{d} ({})", w.prefix),
                _ => w.prefix.clone(),
            };
            lines.push(format!("  accepted: {label}"));
        }
        for r in &rejected_wakers {
            let label = match (&r.handle, &r.device_name) {
                (Some(h), Some(d)) => format!("@{h}/{d} ({})", r.prefix),
                _ => r.prefix.clone(),
            };
            lines.push(format!("  rejected: {label} ({})", r.reason));
        }
        lines.push(
            "  Note: each waker must run `hogman wake trust` before outbound wakes activate."
                .to_owned(),
        );
        io.write_output(&format!("{}\n", lines.join("\n")))?;
    }

    Ok(())
}

async fn execute_wake_revoke_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeRevokeOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    ensure_pen_active_record(&rec)?;

    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let my_device_pk = sk_device.public_key();

    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    let _gmk =
        load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state).await?;
    let dir =
        load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_device).await?;

    let summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
    let published_keys: BTreeSet<String> = summary
        .published_wakers
        .iter()
        .map(|pw| pw.waker_device_pubkey_hex.clone())
        .collect();

    let mut selected_pks: Vec<Ed25519PublicKey> = Vec::new();
    let mut seen: BTreeSet<Ed25519PublicKey> = BTreeSet::new();

    if opts.to.is_empty() {
        for pw in &summary.published_wakers {
            let pk = Ed25519PublicKey::from_hex(&pw.waker_device_pubkey_hex)?;
            if seen.insert(pk) {
                selected_pks.push(pk);
            }
        }
    } else {
        for raw_peer in &opts.to {
            let pk = match resolve_stream_peer_arg(&state, Some(&dir), raw_peer, false) {
                Ok(resolved) => resolved.peer_id,
                Err(primary_err) => {
                    match resolve_peer_from_known_keys(&published_keys, Some(&dir), raw_peer)? {
                        Some(known_pk) => known_pk,
                        None => return Err(primary_err),
                    }
                }
            };
            if pk == my_device_pk {
                bail!("cannot revoke wake hook targeting this own device");
            }
            if seen.insert(pk) {
                selected_pks.push(pk);
            }
        }
    }

    let mut active_targets: Vec<Ed25519PublicKey> = Vec::new();
    let mut revoked_local_targets: Vec<Ed25519PublicKey> = Vec::new();
    for pk in &selected_pks {
        if state.active_devices().contains_key(pk) && !state.revoked_pubkeys().contains(pk) {
            active_targets.push(*pk);
        } else {
            revoked_local_targets.push(*pk);
        }
    }

    let mut config_seq: Option<u64> = None;
    let mut cleared_wakers: Vec<WakePeerRefJson> = Vec::new();
    let mut rejected_wakers: Vec<WakePeerRejectedJson> = Vec::new();
    let mut to_remove_locally: Vec<Ed25519PublicKey> = Vec::new();

    if !active_targets.is_empty() {
        let seq = allocate_next_publish_config_seq_atomic(store.root_dir(), &rec.group_id)?;
        config_seq = Some(seq);
        for waker_pk in &active_targets {
            let mut cfg = SignedWakeConfig {
                version: WAKE_CONFIG_VERSION,
                group_id: rec.group_id,
                bot_device_pubkey: my_device_pk,
                waker_device_pubkey: *waker_pk,
                config_seq: seq,
                action: WakeAction::Clear,
                sig: Ed25519Signature([0u8; 64]),
            };
            cfg.sign(&sk_device)?;
            let cbor = cfg.to_canonical_cbor()?;
            drop(cfg);

            let outcome = send_direct_message(
                &client,
                &sk_device,
                &state,
                &dir,
                RecipientTarget::Device(*waker_pk),
                MailBody::WakeConfig(cbor),
                now_unix,
            )
            .await?;

            if outcome.accepted_devices.contains(waker_pk) {
                cleared_wakers.push(make_peer_ref_json(waker_pk, Some(&dir)));
                to_remove_locally.push(*waker_pk);
            } else {
                let reason = outcome
                    .rejected
                    .first()
                    .map(|r| sanitize_cli_display(&r.reason))
                    .unwrap_or_else(|| "not accepted by registry".to_owned());
                let base = make_peer_ref_json(waker_pk, Some(&dir));
                rejected_wakers.push(WakePeerRejectedJson {
                    peer_id: base.peer_id,
                    prefix: base.prefix,
                    handle: base.handle,
                    device_name: base.device_name,
                    reason,
                });
            }
        }
    }

    let mut pruned_revoked_wakers: Vec<WakePeerRefJson> = Vec::new();
    for pk in &revoked_local_targets {
        pruned_revoked_wakers.push(make_peer_ref_json(pk, Some(&dir)));
        to_remove_locally.push(*pk);
    }

    let removed_local_records =
        remove_published_wakers_atomic(store.root_dir(), &rec.group_id, &to_remove_locally)?;

    // Always emit explicit provider-token rotation reminder on stderr (Design v2.1 §4.2).
    let affected_hex: BTreeSet<String> = selected_pks.iter().map(Ed25519PublicKey::to_hex).collect();
    let affected_hosts: BTreeSet<String> = summary
        .published_wakers
        .iter()
        .filter(|pw| affected_hex.contains(&pw.waker_device_pubkey_hex))
        .map(|pw| sanitize_cli_display(&pw.url_host))
        .collect();
    let host_hint = if affected_hosts.is_empty() {
        String::new()
    } else {
        format!(
            " ({})",
            affected_hosts.into_iter().collect::<Vec<_>>().join(", ")
        )
    };
    io.write_prompt(&format!(
        "Reminder: Sending a signed wake Clear removes the hook on honest wakers, but previously authorized wakers already decrypted the webhook URL and bearer token. Rotate the trigger URL / bearer token at your webhook provider{host_hint} to invalidate prior credentials.\n"
    ))?;

    if !active_targets.is_empty() && cleared_wakers.is_empty() && pruned_revoked_wakers.is_empty() {
        bail!(
            "failed sending wake revoke Clear to all {} active target waker(s)",
            active_targets.len()
        );
    }

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "config_seq": config_seq,
            "cleared": cleared_wakers,
            "pruned_revoked": pruned_revoked_wakers,
            "rejected": rejected_wakers,
            "removed_published_records": removed_local_records,
            "rotation_reminder": true,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_pen = sanitize_cli_display(&rec.pen_slug);
        if selected_pks.is_empty() {
            io.write_output(&format!(
                "No published wakers recorded in pen '{safe_pen}'.\n"
            ))?;
        } else {
            let seq_note = config_seq
                .map(|s| format!(" (seq={s})"))
                .unwrap_or_default();
            let mut lines = vec![format!(
                "Revoked wake hook{seq_note} in pen '{safe_pen}': {} cleared, {} revoked waker(s) pruned locally, {} rejected",
                cleared_wakers.len(),
                pruned_revoked_wakers.len(),
                rejected_wakers.len()
            )];
            for w in &cleared_wakers {
                lines.push(format!("  cleared: [{}]", w.prefix));
            }
            for w in &pruned_revoked_wakers {
                lines.push(format!("  pruned revoked locally: [{}]", w.prefix));
            }
            for r in &rejected_wakers {
                lines.push(format!("  rejected: [{}] ({})", r.prefix, r.reason));
            }
            io.write_output(&format!("{}\n", lines.join("\n")))?;
        }
    }

    Ok(())
}

fn execute_wake_set_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeSetOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let reads_stdin = opts.config_file.as_deref() == Some(Path::new("-"));
    if opts.config_file.is_none() && (ctx.json || !io.is_interactive()) {
        bail!("--config-file <path|-> is required in non-interactive or --json mode");
    }
    if (reads_stdin || ctx.json || !io.is_interactive()) && !opts.yes {
        bail!(
            "--yes is required when running `hogman wake set` with `--config-file -`, `--json`, or non-interactive stdin"
        );
    }

    let store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), reads_stdin, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    ensure_pen_active_record(&rec)?;

    let state = require_local_authority_state(&store, &rec)?;
    let resolved_peer =
        resolve_stream_peer_arg(&state, rec.directory.as_ref(), &opts.peer, false)?;
    let bot_hex = resolved_peer.peer_id.to_hex();

    // Fail fast before prompting for secrets/consent if an active PeerPublished binding exists.
    let existing_summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
    if let Some(existing) = existing_summary.bindings.get(&bot_hex)
        && existing.source == WakeBindingSource::PeerPublished
        && existing.state != WakeBindingState::Cleared
    {
        bail!(
            "cannot overwrite active peer-published wake binding for this bot; run `hogman wake remove` first"
        );
    }

    let validated = load_or_prompt_wake_config(ctx, opts.config_file.as_deref(), now_unix, io)?;
    let url_host = validated.parsed_url.url_host.clone();
    let path_fp = compute_wake_path_fp(
        &rec.group_id,
        &resolved_peer.peer_id,
        &validated.parsed_url.normalized_path_and_query,
    );
    let (_, _, bot_label) = format_peer_identity(&resolved_peer.peer_id, rec.directory.as_ref());

    let consent = format_wake_consent_prompt(&WakeConsentDetails {
        pen_slug: &rec.pen_slug,
        bot_label: &bot_label,
        source: WakeBindingSource::LocalManual,
        url_host: &url_host,
        path_fp: &path_fp,
        min_interval_secs: validated.min_interval_secs,
        max_per_day: validated.max_per_day,
        expires_at_unix: Some(validated.expires_at_unix),
    });

    if opts.yes {
        if !ctx.json {
            io.write_prompt(&format!("{consent}\n"))?;
        }
    } else {
        io.write_prompt(&format!("{consent}\n\n"))?;
        let confirm_prompt =
            format!("Type '{url_host}' to save this wake hook [anything else cancels]: ");
        match prompt_exact_token(io, &confirm_prompt, &url_host)? {
            PromptOutcome::Matched(_) => {}
            PromptOutcome::Mismatch => {
                bail!(
                    "wake hook canceled (typed host did not match '{}')",
                    sanitize_cli_display(&url_host)
                );
            }
            PromptOutcome::Eof => bail!("wake hook canceled (EOF)"),
        }
    }

    let saved = set_local_manual_wake_atomic(
        store.root_dir(),
        &rec.group_id,
        &resolved_peer.peer_id,
        LocalManualWakeInput {
            secrets: validated.secrets.clone(),
            min_interval_secs: validated.min_interval_secs,
            max_per_day: validated.max_per_day,
            expires_at_unix: Some(validated.expires_at_unix),
        },
        now_unix,
    )?;
    drop(validated);

    let saved_state = saved.state;
    let saved_min_iv = saved.effective_min_interval_secs();
    let saved_max_day = saved.effective_max_per_day();
    let saved_expires = saved.expires_at_unix;
    let saved_path_fp = saved.trusted_path_fp.clone().unwrap_or(path_fp);
    // Drop/zeroize saved record (which carries WakeHookSecrets) immediately.
    drop(saved);

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "bot_peer_id": bot_hex,
            "bot_prefix": &bot_hex[..12],
            "source": "local_manual",
            "state": state_snake_str(saved_state),
            "url_host": url_host,
            "path_fingerprint": saved_path_fp,
            "min_interval_secs": saved_min_iv,
            "max_per_day": saved_max_day,
            "expires_at_unix": saved_expires,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_pen = sanitize_cli_display(&rec.pen_slug);
        let safe_host = sanitize_cli_display(&url_host);
        io.write_output(&format!(
            "Saved local manual wake hook for {bot_label} in pen '{safe_pen}':\n  destination: https://{safe_host}  fingerprint: path#{saved_path_fp}\n  limits: min {saved_min_iv}s, max {saved_max_day}/day\n"
        ))?;
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize)]
struct WakeListEntryJson {
    bot_peer_id: String,
    bot_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    source: &'static str,
    state: &'static str,
    effective_status: &'static str,
    expired: bool,
    config_seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pinned_url_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current_url_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trusted_path_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_fingerprint: Option<String>,
    path_changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_changed_at_unix: Option<i64>,
    min_interval_secs: u32,
    max_per_day: u32,
    daily_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_unix: Option<i64>,
    consecutive_4xx: u32,
    consecutive_transient: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_wake_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_wake_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_http_status: Option<u16>,
}

fn project_list_entry(
    summary: &WakeBindingSummary,
    dir: Option<&DirectorySnapshot>,
    now_unix: i64,
) -> (WakeListEntryJson, String) {
    let (handle, device_name, bot_label) =
        format_peer_identity_hex(&summary.bot_device_pubkey_hex, dir);
    let expired = summary.is_expired(now_unix);
    let effective_status = if expired {
        "expired"
    } else {
        state_snake_str(summary.state)
    };
    let bot_prefix: String = summary.bot_device_pubkey_hex.chars().take(12).collect();
    let entry = WakeListEntryJson {
        bot_peer_id: summary.bot_device_pubkey_hex.clone(),
        bot_prefix,
        handle,
        device_name,
        source: source_snake_str(summary.source),
        state: state_snake_str(summary.state),
        effective_status,
        expired,
        config_seq: summary.last_seen_config_seq,
        pinned_url_host: summary.pinned_url_host.clone(),
        current_url_host: summary.current_url_host.clone(),
        trusted_path_fingerprint: summary.trusted_path_fp.clone(),
        path_fingerprint: summary.current_path_fp.clone(),
        path_changed: summary.is_path_changed(),
        path_changed_at_unix: summary.path_changed_at_unix,
        min_interval_secs: summary.effective_min_interval_secs,
        max_per_day: summary.effective_max_per_day,
        daily_count: summary.effective_daily_count(now_unix),
        expires_at_unix: summary.expires_at_unix,
        consecutive_4xx: summary.consecutive_4xx,
        consecutive_transient: summary.consecutive_transient,
        last_wake_at_unix: summary.last_wake_at_unix,
        last_wake_status: summary.last_wake_status.clone(),
        last_http_status: summary.last_http_status,
    };
    (entry, bot_label)
}

#[derive(Debug, Clone, Serialize)]
struct WakePublishedTargetJson {
    waker_peer_id: String,
    waker_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    url_host: String,
    config_seq: u64,
    published_at_unix: i64,
}

fn execute_wake_list_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeListOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    // Strictly read-only, zero network calls, zero secrets.
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
    let last_inbox_poll_unix =
        get_last_direct_poll_unix_readonly(store.root_dir(), &rec.group_id)?;

    let mut entries: Vec<(WakeListEntryJson, String)> = summary
        .bindings
        .values()
        .filter(|b| b.state != WakeBindingState::Cleared)
        .map(|b| project_list_entry(b, rec.directory.as_ref(), now_unix))
        .collect();
    entries.sort_by(|a, b| a.0.bot_peer_id.cmp(&b.0.bot_peer_id));

    let mut published_to: Vec<(WakePublishedTargetJson, String)> = summary
        .published_wakers
        .iter()
        .map(|pw| {
            let (handle, device_name, waker_label) =
                format_peer_identity_hex(&pw.waker_device_pubkey_hex, rec.directory.as_ref());
            let waker_prefix: String = pw.waker_device_pubkey_hex.chars().take(12).collect();
            (
                WakePublishedTargetJson {
                    waker_peer_id: pw.waker_device_pubkey_hex.clone(),
                    waker_prefix,
                    handle,
                    device_name,
                    url_host: pw.url_host.clone(),
                    config_seq: pw.config_seq,
                    published_at_unix: pw.published_at_unix,
                },
                waker_label,
            )
        })
        .collect();
    published_to.sort_by(|a, b| a.0.waker_peer_id.cmp(&b.0.waker_peer_id));

    if ctx.json {
        let json_entries: Vec<WakeListEntryJson> = entries.into_iter().map(|(e, _)| e).collect();
        let json_published: Vec<WakePublishedTargetJson> =
            published_to.into_iter().map(|(p, _)| p).collect();
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "bindings": json_entries,
            "published_to": json_published,
            "last_inbox_poll_unix": last_inbox_poll_unix,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        return Ok(());
    }

    let safe_pen = sanitize_cli_display(&rec.pen_slug);
    if entries.is_empty() && published_to.is_empty() {
        io.write_output(&format!(
            "No wake hooks configured for pen '{safe_pen}'.\n"
        ))?;
        return Ok(());
    }

    let mut lines = vec![format!("Wake hooks — {safe_pen}")];
    for (entry, bot_label) in &entries {
        lines.push(format!(
            "  {bot_label}  [{}]  source={}  seq={}",
            entry.effective_status, entry.source, entry.config_seq
        ));

        let fp_part = match &entry.path_fingerprint {
            Some(fp) => {
                let badge = if entry.path_changed { " (changed)" } else { "" };
                format!("  fingerprint: path#{}{badge}", sanitize_cli_display(fp))
            }
            None => String::new(),
        };
        if entry.state == "reconsent_required" {
            let pinned = entry
                .pinned_url_host
                .as_deref()
                .map(sanitize_cli_display)
                .unwrap_or_else(|| "none".to_owned());
            let pending = entry
                .current_url_host
                .as_deref()
                .map(sanitize_cli_display)
                .unwrap_or_else(|| "none".to_owned());
            lines.push(format!(
                "    pinned: https://{pinned} -> pending: https://{pending}{fp_part}"
            ));
        } else {
            let host = entry
                .current_url_host
                .as_deref()
                .or(entry.pinned_url_host.as_deref())
                .map(sanitize_cli_display)
                .unwrap_or_else(|| "unknown".to_owned());
            lines.push(format!("    destination: https://{host}{fp_part}"));
        }

        let expiry_text = match entry.expires_at_unix {
            Some(exp) if entry.expired => format!("expired ({})", style::format_unix_brief(exp)),
            Some(exp) => style::format_unix_brief(exp),
            None => "none".to_owned(),
        };
        lines.push(format!(
            "    limits: min {}s, {}/{} today  expires: {expiry_text}",
            entry.min_interval_secs, entry.daily_count, entry.max_per_day
        ));

        let last_wake_part = match (&entry.last_wake_status, entry.last_http_status) {
            (Some(status), Some(code)) => format!(
                "  last: {} (HTTP {code})",
                sanitize_cli_display(status)
            ),
            (Some(status), None) => format!("  last: {}", sanitize_cli_display(status)),
            (None, Some(code)) => format!("  last: HTTP {code}"),
            (None, None) => String::new(),
        };
        lines.push(format!(
            "    breaker: 4xx={}, transient={}{last_wake_part}",
            entry.consecutive_4xx, entry.consecutive_transient
        ));
    }

    if !published_to.is_empty() {
        lines.push("Published wake targets:".to_owned());
        for (target, waker_label) in &published_to {
            let host = sanitize_cli_display(&target.url_host);
            let published_at = style::format_unix_brief(target.published_at_unix);
            lines.push(format!(
                "  {waker_label}  destination: https://{host}  seq={}  published: {published_at}",
                target.config_seq
            ));
        }
    }

    io.write_output(&format!("{}\n", lines.join("\n")))?;
    Ok(())
}

fn execute_wake_trust_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeTrustOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    if opts.yes && opts.host.is_none() {
        bail!("--yes requires --host <expected_host> to pin the trusted wake destination");
    }
    if !opts.yes && (ctx.json || !io.is_interactive()) {
        bail!(
            "interactive confirmation is required for `hogman wake trust` (pass --host <expected_host> --yes for non-interactive mode)"
        );
    }
    let normalized_host_flag = match opts.host.as_deref() {
        Some(h) => Some(normalize_host_arg(h)?),
        None => None,
    };

    let store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    ensure_pen_active_record(&rec)?;

    let state = require_local_authority_state(&store, &rec)?;
    let resolved_peer =
        resolve_stream_peer_arg(&state, rec.directory.as_ref(), &opts.peer, false)?;
    let bot_hex = resolved_peer.peer_id.to_hex();

    // Load secret-free projection only so `trust` display never touches WakeHookSecrets.
    let summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
    let Some(binding) = summary.bindings.get(&bot_hex) else {
        bail!("no wake binding found for target bot device");
    };
    if binding.state == WakeBindingState::Cleared {
        bail!("cannot trust a cleared wake binding");
    }
    if binding.is_expired(now_unix) {
        bail!("cannot trust an expired wake binding");
    }
    let Some(ref current_host) = binding.current_url_host else {
        bail!("wake binding has no webhook host to trust");
    };
    let Some(ref current_path_fp) = binding.current_path_fp else {
        bail!("wake binding has no path fingerprint to display");
    };

    if let Some(ref expected) = normalized_host_flag
        && expected != current_host
    {
        bail!(
            "expected wake host '{}' does not match stored binding host '{}'",
            sanitize_cli_display(expected),
            sanitize_cli_display(current_host)
        );
    }

    let expected_host = normalized_host_flag
        .as_deref()
        .unwrap_or(current_host.as_str());
    let effective_min_iv = opts
        .min_interval
        .unwrap_or(binding.bot_min_interval_secs)
        .max(binding.bot_min_interval_secs);
    let effective_max_day = opts
        .max_per_day
        .unwrap_or(binding.bot_max_per_day)
        .min(binding.bot_max_per_day);
    let (_, _, bot_label) = format_peer_identity(&resolved_peer.peer_id, rec.directory.as_ref());

    let consent = format_wake_consent_prompt(&WakeConsentDetails {
        pen_slug: &rec.pen_slug,
        bot_label: &bot_label,
        source: binding.source,
        url_host: current_host,
        path_fp: current_path_fp,
        min_interval_secs: effective_min_iv,
        max_per_day: effective_max_day,
        expires_at_unix: binding.expires_at_unix,
    });

    if opts.yes {
        if !ctx.json {
            io.write_prompt(&format!("{consent}\n"))?;
        }
    } else {
        io.write_prompt(&format!("{consent}\n\n"))?;
        let confirm_prompt =
            format!("Type '{current_host}' to trust this wake hook [anything else cancels]: ");
        match prompt_exact_token(io, &confirm_prompt, current_host)? {
            PromptOutcome::Matched(_) => {}
            PromptOutcome::Mismatch => {
                bail!(
                    "wake trust canceled (typed host did not match '{}')",
                    sanitize_cli_display(current_host)
                );
            }
            PromptOutcome::Eof => bail!("wake trust canceled (EOF)"),
        }
    }

    let trusted = trust_wake_binding_atomic(
        store.root_dir(),
        &rec.group_id,
        &resolved_peer.peer_id,
        expected_host,
        opts.min_interval,
        opts.max_per_day,
        now_unix,
    )?;

    let pinned_host = trusted
        .pinned_url_host
        .clone()
        .unwrap_or_else(|| current_host.clone());
    let trusted_fp = trusted
        .trusted_path_fp
        .clone()
        .unwrap_or_else(|| current_path_fp.clone());
    let out_min_iv = trusted.effective_min_interval_secs();
    let out_max_day = trusted.effective_max_per_day();
    let out_expires = trusted.expires_at_unix;
    let out_seq = trusted.last_seen_config_seq;
    let out_state = trusted.state;
    drop(trusted);

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "bot_peer_id": bot_hex,
            "bot_prefix": &bot_hex[..12],
            "state": state_snake_str(out_state),
            "pinned_url_host": pinned_host,
            "path_fingerprint": trusted_fp,
            "config_seq": out_seq,
            "min_interval_secs": out_min_iv,
            "max_per_day": out_max_day,
            "expires_at_unix": out_expires,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_pen = sanitize_cli_display(&rec.pen_slug);
        let safe_host = sanitize_cli_display(&pinned_host);
        io.write_output(&format!(
            "Trusted wake hook for {bot_label} in pen '{safe_pen}':\n  destination: https://{safe_host}  fingerprint: path#{trusted_fp}\n  limits: min {out_min_iv}s, max {out_max_day}/day\n"
        ))?;
    }

    Ok(())
}

fn format_slot_rejection(reason: &WakeSlotRejection) -> String {
    match reason {
        WakeSlotRejection::PenNotActive => {
            "pen is not active (frozen, pending delete, or quarantined)".to_owned()
        }
        WakeSlotRejection::BotNotActive => {
            "target bot device is not active or has been revoked".to_owned()
        }
        WakeSlotRejection::NotFound => "no wake binding found for target bot device".to_owned(),
        WakeSlotRejection::NotTrusted(WakeBindingState::PendingConsent) => {
            "wake binding is pending consent; run `hogman wake trust <peer>` first".to_owned()
        }
        WakeSlotRejection::NotTrusted(WakeBindingState::ReconsentRequired) => {
            "wake host changed and requires re-consent; run `hogman wake trust <peer>` first"
                .to_owned()
        }
        WakeSlotRejection::NotTrusted(WakeBindingState::Cleared) => {
            "wake binding has been cleared".to_owned()
        }
        WakeSlotRejection::NotTrusted(other) => {
            format!(
                "wake binding state '{}' does not permit test",
                state_snake_str(*other)
            )
        }
        WakeSlotRejection::Expired => "wake binding has expired".to_owned(),
        WakeSlotRejection::HalfOpenBusy => "a half-open wake probe is already in flight".to_owned(),
        WakeSlotRejection::HalfOpenConsumed => {
            "half-open wake probe was already consumed".to_owned()
        }
        WakeSlotRejection::NoTrailingPending => "no trailing wake pending".to_owned(),
        WakeSlotRejection::DailyCapReached {
            daily_count,
            max_per_day,
        } => format!("wake daily cap reached ({daily_count}/{max_per_day})"),
        WakeSlotRejection::Cooldown { retry_after_unix } => {
            format!(
                "wake cooldown active (next allowed at {})",
                style::format_unix_brief(*retry_after_unix)
            )
        }
        WakeSlotRejection::MissingSecrets => {
            "wake binding has no stored webhook configuration".to_owned()
        }
    }
}

fn outcome_status_class_and_http(outcome: &WakeHttpOutcome) -> (&'static str, Option<u16>) {
    match *outcome {
        WakeHttpOutcome::HttpStatus { status, .. } if (200..=299).contains(&status) => {
            ("ok", Some(status))
        }
        WakeHttpOutcome::HttpStatus { status: 429, .. } => ("http_429", Some(429)),
        WakeHttpOutcome::HttpStatus { status, .. } if (400..=499).contains(&status) => {
            ("http_4xx", Some(status))
        }
        WakeHttpOutcome::HttpStatus { status, .. } if (500..=599).contains(&status) => {
            ("http_5xx", Some(status))
        }
        WakeHttpOutcome::HttpStatus { status, .. } => ("http_other", Some(status)),
        WakeHttpOutcome::Error { class, .. } => (class.as_str(), None),
    }
}

async fn execute_wake_test_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeTestOptions,
    executor: &dyn WakeHttpExecutor,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let mut store = ClientStore::open(ctx.state_dir.clone())?;
    let keychain = open_hot_keychain(&ctx.state_dir)?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    ensure_pen_active_record(&rec)?;

    let master_seed = load_master_seed_readonly(&keychain)?;
    let sk_device = derive_pen_transport_key(&master_seed, &rec.group_id);
    let client = RegistryClient::for_state_dir(
        store.root_dir(),
        rec.registry_url.clone(),
        ctx.allow_insecure_http,
    )?;

    // Sync fresh Layer-0 AuthorityState before resolving or testing.
    let (state, _meta) =
        sync_authority_state_from_registry(&mut store, &client, &sk_device, &rec.group_id).await?;
    let _ = load_or_unwrap_verified_pen_gmk(&mut store, &keychain, &client, &sk_device, &state)
        .await;
    let dir = load_or_hydrate_directory(&store, &keychain, &state, Some(&client), &sk_device)
        .await
        .ok()
        .or_else(|| rec.directory.clone());

    let resolved_peer = resolve_stream_peer_arg(&state, dir.as_ref(), &opts.peer, false)?;
    let bot_pk = resolved_peer.peer_id;
    let bot_hex = bot_pk.to_hex();
    let (_, _, bot_label) = format_peer_identity(&bot_pk, dir.as_ref());

    let reservation = match reserve_wake_slot_with_authority_atomic(
        store.root_dir(),
        &rec.group_id,
        &state,
        &bot_pk,
        now_unix,
        WakeSlotMode::ManualTest,
    )? {
        WakeSlotReservation::Reserved(res) => res,
        WakeSlotReservation::Rejected(reason) => {
            bail!("{}", format_slot_rejection(&reason));
        }
    };

    let url_host = reservation.url_host.clone();
    let outcome = executor
        .execute_wake(
            &reservation.pen_slug,
            &reservation.bot_device_pubkey,
            &reservation.secrets,
        )
        .await;
    // Immediately drop reservation to zeroize WakeHookSecrets before persistence or output.
    drop(reservation);

    let recorded = record_wake_result_atomic(
        store.root_dir(),
        &rec.group_id,
        &bot_pk,
        &outcome,
        now_unix,
    )?;

    let (status_class, http_status) = outcome_status_class_and_http(&outcome);
    let latency_ms = outcome.latency_ms();
    let ok = outcome.is_success();
    let previous_state = recorded.as_ref().map(|r| state_snake_str(r.previous_state));
    let new_state = recorded.as_ref().map(|r| state_snake_str(r.new_state));
    let circuit_breaker_cleared = recorded.as_ref().is_some_and(|r| {
        r.previous_state == WakeBindingState::PausedCircuitBreaker
            && r.new_state == WakeBindingState::Trusted
    });
    let circuit_breaker_tripped = recorded
        .as_ref()
        .is_some_and(|r| r.circuit_breaker_tripped);

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "bot_peer_id": bot_hex,
            "bot_prefix": &bot_hex[..12],
            "url_host": url_host,
            "ok": ok,
            "status_class": status_class,
            "http_status": http_status,
            "latency_ms": latency_ms,
            "previous_state": previous_state,
            "new_state": new_state,
            "circuit_breaker_cleared": circuit_breaker_cleared,
            "circuit_breaker_tripped": circuit_breaker_tripped,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_host = sanitize_cli_display(&url_host);
        let http_part = http_status
            .map(|c| format!(" (HTTP {c})"))
            .unwrap_or_default();
        let result_word = if ok { "succeeded" } else { "failed" };
        let mut lines = vec![format!(
            "Wake test {result_word} for {bot_label} -> https://{safe_host}: {status_class}{http_part} in {latency_ms}ms"
        )];
        if let (Some(prev), Some(next)) = (previous_state, new_state) {
            if circuit_breaker_cleared {
                lines.push(format!(
                    "  state: {prev} -> {next} (circuit breaker cleared)"
                ));
            } else if circuit_breaker_tripped {
                lines.push(format!(
                    "  state: {prev} -> {next} (circuit breaker tripped)"
                ));
            } else {
                lines.push(format!("  state: {prev} -> {next}"));
            }
        }
        io.write_output(&format!("{}\n", lines.join("\n")))?;
    }

    if !ok {
        let detail = match http_status {
            Some(code) => format!("{status_class} (HTTP {code})"),
            None => status_class.to_owned(),
        };
        bail!("wake test failed: {detail}");
    }

    Ok(())
}

fn execute_wake_remove_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeRemoveOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    let store = ClientStore::open(ctx.state_dir.clone())?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();

    if opts.all {
        let removed_count =
            remove_all_wake_bindings_atomic(store.root_dir(), &rec.group_id, now_unix)?;
        if ctx.json {
            let payload = serde_json::json!({
                "pen": rec.pen_slug,
                "group_id": rec.group_id.to_hex(),
                "all": true,
                "removed_count": removed_count,
            });
            io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        } else {
            let safe_pen = sanitize_cli_display(&rec.pen_slug);
            io.write_output(&format!(
                "Removed {removed_count} wake binding(s) from pen '{safe_pen}'.\n"
            ))?;
        }
        return Ok(());
    }

    let Some(raw_peer) = opts.peer.as_deref() else {
        bail!("specify a <peer> or pass --all");
    };

    let auth_state = store.load_pen_authority_log_readonly(&rec.group_id)?;
    let bot_pk = match auth_state
        .as_ref()
        .map(|st| resolve_stream_peer_arg(st, rec.directory.as_ref(), raw_peer, false))
    {
        Some(Ok(resolved)) => resolved.peer_id,
        primary => {
            // Fallback for offline/revoked bots: accept exact 64-hex peer_id OR unambiguous
            // cached directory match among keys present in `wakes.json`.
            let trimmed = raw_peer.trim();
            if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                let pk = Ed25519PublicKey::from_hex(&trimmed.to_ascii_lowercase())?;
                pk.validate()?;
                pk
            } else {
                let summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
                let known_keys: BTreeSet<String> = summary.bindings.keys().cloned().collect();
                match resolve_peer_from_known_keys(&known_keys, rec.directory.as_ref(), raw_peer)? {
                    Some(pk) => pk,
                    None => match primary {
                        Some(Err(err)) => return Err(err),
                        _ => bail!(
                            "could not resolve peer '{}' locally (pass a 64-hex peer_id or run `hogman sync`)",
                            sanitize_cli_display(raw_peer)
                        ),
                    },
                }
            }
        }
    };

    let removed =
        remove_wake_binding_atomic(store.root_dir(), &rec.group_id, &bot_pk, now_unix)?;
    let bot_hex = bot_pk.to_hex();
    let (_, _, bot_label) = format_peer_identity(&bot_pk, rec.directory.as_ref());

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "all": false,
            "bot_peer_id": bot_hex,
            "bot_prefix": &bot_hex[..12],
            "removed": removed,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
    } else {
        let safe_pen = sanitize_cli_display(&rec.pen_slug);
        if removed {
            io.write_output(&format!(
                "Removed wake binding for {bot_label} in pen '{safe_pen}'.\n"
            ))?;
        } else {
            io.write_output(&format!(
                "No active wake binding found for {bot_label} in pen '{safe_pen}'.\n"
            ))?;
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Serialize)]
struct WakePathChangedBotJson {
    bot_peer_id: String,
    bot_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_changed_at_unix: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
struct WakeRevokedPublisherJson {
    waker_peer_id: String,
    waker_prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    url_host: String,
    config_seq: u64,
    warning: String,
}

fn execute_wake_status_inner<IO: WakePromptIo>(
    ctx: &CliContext,
    opts: WakeStatusOptions,
    now_unix: i64,
    io: &mut IO,
) -> anyhow::Result<()> {
    // Strictly read-only, zero network calls, zero secrets.
    let store = ClientStore::open_readonly(ctx.state_dir.clone())?;
    let resolved_pen = resolve_pen_for_wake(ctx, &store, opts.pen.as_deref(), false, io)?;
    let rec = resolve_pen(&store, &resolved_pen.pen)?.clone();
    let summary = load_pen_wakes_summary_readonly(store.root_dir(), &rec.group_id)?;
    let last_inbox_poll_unix =
        get_last_direct_poll_unix_readonly(store.root_dir(), &rec.group_id)?;
    let auth_state = store.load_pen_authority_log_readonly(&rec.group_id)?;

    let mut trusted = 0usize;
    let mut pending_consent = 0usize;
    let mut reconsent_required = 0usize;
    let mut half_open_probe = 0usize;
    let mut paused_circuit_breaker = 0usize;
    let mut expired = 0usize;
    let mut path_changed = 0usize;
    let mut daily_sent_total = 0u64;
    let mut daily_cap_total = 0u64;
    let mut path_changed_bots: Vec<WakePathChangedBotJson> = Vec::new();

    for binding in summary.bindings.values() {
        if binding.state == WakeBindingState::Cleared {
            continue;
        }
        daily_sent_total =
            daily_sent_total.saturating_add(u64::from(binding.effective_daily_count(now_unix)));
        daily_cap_total =
            daily_cap_total.saturating_add(u64::from(binding.effective_max_per_day));

        if binding.is_expired(now_unix) {
            expired += 1;
        } else {
            match binding.state {
                WakeBindingState::Trusted => trusted += 1,
                WakeBindingState::PendingConsent => pending_consent += 1,
                WakeBindingState::ReconsentRequired => reconsent_required += 1,
                WakeBindingState::HalfOpenProbe => half_open_probe += 1,
                WakeBindingState::PausedCircuitBreaker => paused_circuit_breaker += 1,
                WakeBindingState::Cleared => {}
            }
        }

        if binding.is_path_changed() {
            path_changed += 1;
            let (handle, device_name, _) =
                format_peer_identity_hex(&binding.bot_device_pubkey_hex, rec.directory.as_ref());
            let bot_prefix: String = binding.bot_device_pubkey_hex.chars().take(12).collect();
            path_changed_bots.push(WakePathChangedBotJson {
                bot_peer_id: binding.bot_device_pubkey_hex.clone(),
                bot_prefix,
                handle,
                device_name,
                url_host: binding
                    .current_url_host
                    .clone()
                    .or_else(|| binding.pinned_url_host.clone()),
                path_fingerprint: binding.current_path_fp.clone(),
                path_changed_at_unix: binding.path_changed_at_unix,
            });
        }
    }

    let revoked_raw = match auth_state.as_ref() {
        Some(st) => detect_revoked_published_wakers_readonly(store.root_dir(), &rec.group_id, st)?,
        None => Vec::new(),
    };
    let mut revoked_published_wakers: Vec<WakeRevokedPublisherJson> =
        Vec::with_capacity(revoked_raw.len());
    for rw in &revoked_raw {
        let warning = format_revoked_published_waker_warning_with_dir(rw, rec.directory.as_ref());
        // Always emit Design v2.1 §4.2 warning on stderr.
        io.write_prompt(&format!("{warning}\n"))?;
        let (handle, device_name, _) =
            format_peer_identity_hex(&rw.waker_device_pubkey_hex, rec.directory.as_ref());
        let waker_prefix: String = rw.waker_device_pubkey_hex.chars().take(12).collect();
        revoked_published_wakers.push(WakeRevokedPublisherJson {
            waker_peer_id: rw.waker_device_pubkey_hex.clone(),
            waker_prefix,
            handle,
            device_name,
            url_host: rw.url_host.clone(),
            config_seq: rw.config_seq,
            warning,
        });
    }

    let published_wakers_count = summary.published_wakers.len();

    if ctx.json {
        let payload = serde_json::json!({
            "pen": rec.pen_slug,
            "group_id": rec.group_id.to_hex(),
            "counts": {
                "trusted": trusted,
                "pending_consent": pending_consent,
                "reconsent_required": reconsent_required,
                "half_open_probe": half_open_probe,
                "paused_circuit_breaker": paused_circuit_breaker,
                "expired": expired,
                "path_changed": path_changed,
            },
            "daily_sent_total": daily_sent_total,
            "daily_cap_total": daily_cap_total,
            "path_changed_bots": path_changed_bots,
            "published_wakers_count": published_wakers_count,
            "revoked_published_wakers": revoked_published_wakers,
            "last_inbox_poll_unix": last_inbox_poll_unix,
        });
        io.write_output(&format!("{}\n", serde_json::to_string_pretty(&payload)?))?;
        return Ok(());
    }

    let safe_pen = sanitize_cli_display(&rec.pen_slug);
    let last_poll_display = last_inbox_poll_unix
        .map(style::format_unix_brief)
        .unwrap_or_else(|| "never".to_owned());
    let mut lines = vec![
        format!("Wake status — {safe_pen}"),
        format!(
            "  bindings: trusted={trusted}, pending_consent={pending_consent}, reconsent_required={reconsent_required}, half_open_probe={half_open_probe}, paused_circuit_breaker={paused_circuit_breaker}, expired={expired}, path_changed={path_changed}"
        ),
        format!("  daily wakes: {daily_sent_total}/{daily_cap_total}"),
        format!(
            "  published wakers: {published_wakers_count} ({} revoked needing rotation)",
            revoked_published_wakers.len()
        ),
        format!("  last inbox poll: {last_poll_display}"),
    ];
    for bot in &path_changed_bots {
        let label = match (&bot.handle, &bot.device_name) {
            (Some(h), Some(d)) => format!("@{h}/{d} ({})", bot.bot_prefix),
            _ => bot.bot_prefix.clone(),
        };
        let host = bot
            .url_host
            .as_deref()
            .map(sanitize_cli_display)
            .unwrap_or_else(|| "unknown".to_owned());
        let fp = bot
            .path_fingerprint
            .as_deref()
            .map(sanitize_cli_display)
            .unwrap_or_else(|| "unknown".to_owned());
        lines.push(format!(
            "  path changed: {label}  destination: https://{host}  fingerprint: path#{fp} (changed)"
        ));
    }

    io.write_output(&format!("{}\n", lines.join("\n")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU16, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use url::Url;

    use hogman_dag::{
        AddDeviceOp, DirectorySnapshot, Ed25519SecretKey, EntryHash, GeneratedRecoveryBundle,
        GenesisOp, Gmk, GroupId, HybridKemKeyPair, LogOp, MemberProfile, PROTOCOL_VERSION,
        RevokeDeviceOp, SigAlg, SignedDirectorySnapshot, UnsignedLogEntry, WrapAlg,
        compute_key_commit, encrypt_directory, sign_device_pop, sign_genesis_freshness_attestation,
        wrap_gmk,
    };

    use crate::config::HogmanConfig;
    use crate::mock_registry::MockRegistry;
    use crate::ops::pobox::sync_direct_inbox;
    use crate::ops::wake_http::{
        WakeHttpBoxFuture, WakeHttpTestOverride, execute_wake_post_with_test_override,
    };
    use crate::ops::{
        load_device_hybrid_kem, load_or_init_master_seed, store_device_hybrid_kem,
        store_owner_secret_key, store_pen_gmk,
    };
    use crate::registry_client::WrapUpload;
    use crate::state::{
        atomic_write_private, load_pen_wakes_readonly, open_device_keychains,
    };

    const CANARY_PATH_1: &str = "wake-canary-path-991";
    const CANARY_PATH_2: &str = "wake-canary-rotated-path-999";
    const CANARY_QUERY: &str = "tok=wake-canary-query-992";
    const CANARY_AUTH: &str = "Bearer wake-test-canary-token-01";
    const CANARY_ACCEPT: &str = "application/vnd.wake-canary-accept+json";
    const CANARY_BODY: &str = "wake-canary-body-995";

    fn assert_no_canaries(context: &str, text: &str) {
        for canary in [
            CANARY_PATH_1,
            CANARY_PATH_2,
            CANARY_QUERY,
            CANARY_AUTH,
            CANARY_ACCEPT,
            CANARY_BODY,
        ] {
            assert!(
                !text.contains(canary),
                "SECRET LEAK in {context}: found canary {canary:?} in:\n{text}"
            );
        }
    }

    fn unique_tmp_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut rnd)
            .unwrap();
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn make_ctx(state_dir: &Path, json: bool) -> CliContext {
        CliContext {
            state_dir: state_dir.to_path_buf(),
            using_default_state_dir: false,
            json,
            verbose: false,
            allow_insecure_http: true,
            password_file: None,
            config: HogmanConfig::default(),
        }
    }

    struct ScriptedWakeIo {
        interactive: bool,
        lines: VecDeque<String>,
        secret_lines: VecDeque<String>,
        secret_no_echo_calls: usize,
        prompts: String,
        output: String,
    }

    impl ScriptedWakeIo {
        fn non_interactive() -> Self {
            Self {
                interactive: false,
                lines: VecDeque::new(),
                secret_lines: VecDeque::new(),
                secret_no_echo_calls: 0,
                prompts: String::new(),
                output: String::new(),
            }
        }

        fn interactive(lines: &[&str], secret_lines: &[&str]) -> Self {
            Self {
                interactive: true,
                lines: lines.iter().map(|s| format!("{s}\n")).collect(),
                secret_lines: secret_lines.iter().map(|s| (*s).to_owned()).collect(),
                secret_no_echo_calls: 0,
                prompts: String::new(),
                output: String::new(),
            }
        }
    }

    impl ApprovePromptIo for ScriptedWakeIo {
        fn is_interactive(&self) -> bool {
            self.interactive
        }

        fn is_prompt_tty(&self) -> bool {
            self.interactive
        }

        fn write_prompt(&mut self, text: &str) -> io::Result<()> {
            self.prompts.push_str(text);
            Ok(())
        }

        fn read_line(&mut self) -> io::Result<Option<String>> {
            Ok(self.lines.pop_front())
        }

        fn write_output(&mut self, text: &str) -> io::Result<()> {
            self.output.push_str(text);
            Ok(())
        }

        fn read_secret_line(&mut self, no_echo: bool) -> io::Result<Option<Zeroizing<String>>> {
            assert!(no_echo, "wake secret prompts must request no_echo=true");
            self.secret_no_echo_calls += 1;
            Ok(self.secret_lines.pop_front().map(Zeroizing::new))
        }
    }

    #[derive(Debug, Default, Clone)]
    struct CapturedWebhookRequest {
        method: String,
        uri: String,
        user_agent: Option<String>,
        content_type: Option<String>,
        authorization: Option<String>,
        accept: Option<String>,
        body: Vec<u8>,
    }

    struct LoopbackTlsWebhookServer {
        addr: SocketAddr,
        ca_der: Vec<u8>,
        status_code: Arc<AtomicU16>,
        captured: Arc<Mutex<Vec<CapturedWebhookRequest>>>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for LoopbackTlsWebhookServer {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    impl LoopbackTlsWebhookServer {
        async fn start(dns_name: &str, initial_status: u16) -> Self {
            hogman_net::ensure_crypto_provider();
            let mut ca_params = rcgen::CertificateParams::default();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

            let mut leaf_params =
                rcgen::CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
            leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
            let leaf_key = rcgen::KeyPair::generate().unwrap();
            let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

            let cert_chain = vec![rustls_pki_types::CertificateDer::from(
                leaf_cert.der().to_vec(),
            )];
            let key = rustls_pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap();
            let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let status_code = Arc::new(AtomicU16::new(initial_status));
            let captured = Arc::new(Mutex::new(Vec::new()));

            let status_srv = Arc::clone(&status_code);
            let captured_srv = Arc::clone(&captured);
            let handle = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let status_srv = Arc::clone(&status_srv);
                    let captured_srv = Arc::clone(&captured_srv);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let status_srv = Arc::clone(&status_srv);
                            let captured_srv = Arc::clone(&captured_srv);
                            async move {
                                let method = req.method().as_str().to_owned();
                                let uri = req.uri().to_string();
                                let headers = req.headers().clone();
                                let body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes().to_vec())
                                    .unwrap_or_default();
                                captured_srv.lock().unwrap().push(CapturedWebhookRequest {
                                    method,
                                    uri,
                                    user_agent: headers
                                        .get(reqwest::header::USER_AGENT)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    content_type: headers
                                        .get(reqwest::header::CONTENT_TYPE)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    authorization: headers
                                        .get(reqwest::header::AUTHORIZATION)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    accept: headers
                                        .get(reqwest::header::ACCEPT)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    body,
                                });
                                let code = status_srv.load(Ordering::SeqCst);
                                let resp = Response::builder()
                                    .status(StatusCode::from_u16(code).unwrap())
                                    .body(Full::new(Bytes::from_static(
                                        b"ignored-response-body-canary",
                                    )))
                                    .unwrap();
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            });

            Self {
                addr,
                ca_der: ca_cert.der().to_vec(),
                status_code,
                captured,
                handle,
            }
        }

        fn set_status(&self, code: u16) {
            self.status_code.store(code, Ordering::SeqCst);
        }

        fn requests(&self) -> Vec<CapturedWebhookRequest> {
            self.captured.lock().unwrap().clone()
        }

        fn executor(&self) -> LoopbackWakeExecutor {
            LoopbackWakeExecutor {
                override_cfg: WakeHttpTestOverride {
                    pinned_addr: self.addr,
                    ca_cert_der: self.ca_der.clone(),
                    connect_timeout: None,
                    total_timeout: None,
                },
            }
        }
    }

    struct LoopbackWakeExecutor {
        override_cfg: WakeHttpTestOverride,
    }

    impl WakeHttpExecutor for LoopbackWakeExecutor {
        fn execute_wake<'a>(
            &'a self,
            pen_slug: &'a str,
            bot_device_pubkey: &'a Ed25519PublicKey,
            secrets: &'a WakeHookSecrets,
        ) -> WakeHttpBoxFuture<'a> {
            let ov = self.override_cfg.clone();
            Box::pin(execute_wake_post_with_test_override(
                pen_slug,
                bot_device_pubkey,
                secrets,
                ov,
            ))
        }
    }

    struct NodeCtx {
        state_dir: PathBuf,
        sk_device: Ed25519SecretKey,
        pk_device: Ed25519PublicKey,
    }

    struct WakeE2eFixture {
        root: PathBuf,
        _registry: MockRegistry,
        reg_url: Url,
        group_id: GroupId,
        pen_slug: String,
        owner_sk: Ed25519SecretKey,
        pk_recovery: Ed25519PublicKey,
        ek_recovery: hogman_dag::HybridKemPublicKey,
        owner: NodeCtx,
        bot_a: NodeCtx,
        waker_1: NodeCtx,
        waker_2: NodeCtx,
        state: AuthorityState,
        dir: DirectorySnapshot,
    }

    impl Drop for WakeE2eFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    impl WakeE2eFixture {
        async fn setup(tag: &str) -> Self {
            hogman_net::ensure_crypto_provider();
            let root = unique_tmp_dir(tag);
            let registry = MockRegistry::start().await;
            let reg_url = registry.public_url().clone();

            let owner_sk = Ed25519SecretKey::generate().unwrap();
            let (group_id, rec_bundle) = GeneratedRecoveryBundle::generate_for_genesis(
                &owner_sk.public_key(),
                WrapAlg::X25519MlKem768,
            )
            .unwrap();
            let gmk = Gmk::generate().unwrap();
            let now = unix_now_secs();
            let pen_slug = "wakecli".to_owned();

            let init_node = |sub: &str| -> (NodeCtx, hogman_dag::HybridKemPublicKey) {
                let state_dir = root.join(sub);
                std::fs::create_dir_all(&state_dir).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700))
                        .unwrap();
                }
                let kc = open_device_keychains(&state_dir).unwrap();
                let seed = load_or_init_master_seed(&kc).unwrap();
                let sk_device = derive_pen_transport_key(&seed, &group_id);
                let pk_device = sk_device.public_key();
                let kp = HybridKemKeyPair::generate().unwrap();
                let ek = kp.public_key().unwrap();
                store_device_hybrid_kem(&kc, group_id, &kp).unwrap();
                store_pen_gmk(&kc, group_id, &gmk).unwrap();
                (
                    NodeCtx {
                        state_dir,
                        sk_device,
                        pk_device,
                    },
                    ek,
                )
            };

            let (owner, owner_ek) = init_node("owner");
            let (bot_a, bot_a_ek) = init_node("bot-a");
            let (waker_1, waker_1_ek) = init_node("waker-1");
            let (waker_2, waker_2_ek) = init_node("waker-2");

            let owner_kc = open_device_keychains(&owner.state_dir).unwrap();
            store_owner_secret_key(&owner_kc, group_id, &owner_sk).unwrap();

            let mut dir = DirectorySnapshot {
                pen_name: "Wake CLI Pen".to_owned(),
                pen_slug: pen_slug.clone(),
                ..Default::default()
            };
            dir.members.insert(
                owner.pk_device,
                MemberProfile {
                    handle: "owner".to_owned(),
                    device_name: "owner-box".to_owned(),
                    member_id: None,
                },
            );
            dir.members.insert(
                bot_a.pk_device,
                MemberProfile {
                    handle: "bota".to_owned(),
                    device_name: "worker-a".to_owned(),
                    member_id: None,
                },
            );
            dir.members.insert(
                waker_1.pk_device,
                MemberProfile {
                    handle: "waker1".to_owned(),
                    device_name: "box1".to_owned(),
                    member_id: None,
                },
            );
            dir.members.insert(
                waker_2.pk_device,
                MemberProfile {
                    handle: "waker2".to_owned(),
                    device_name: "box2".to_owned(),
                    member_id: None,
                },
            );

            let key_commit = compute_key_commit(&group_id, 1, 1, &gmk);
            let owner_wrap = wrap_gmk(&gmk, &owner_ek, &group_id, 1, 1, &owner.pk_device).unwrap();
            let rec_wrap = wrap_gmk(
                &gmk,
                &rec_bundle.ek_recovery,
                &group_id,
                1,
                1,
                &rec_bundle.pk_recovery,
            )
            .unwrap();
            let enc_dir =
                encrypt_directory(&gmk, &group_id, 1, 1, 1, &owner_sk.public_key(), &dir).unwrap();

            let genesis = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id,
                seq: 1,
                prev_hash: EntryHash::ZERO,
                owner_epoch: 1,
                recovery_epoch: 1,
                author: owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::Genesis(Box::new(GenesisOp {
                    pk_owner: owner_sk.public_key(),
                    owner_key_alg: SigAlg::Ed25519,
                    pk_recovery: rec_bundle.pk_recovery,
                    recovery_key_alg: SigAlg::Ed25519,
                    ek_recovery: rec_bundle.ek_recovery.clone(),
                    enc_dk_recovery: rec_bundle.enc_dk_recovery,
                    initial_device_pubkey: owner.pk_device,
                    initial_device_key_alg: SigAlg::Ed25519,
                    initial_device_ek: owner_ek.clone(),
                    initial_device_pop: sign_device_pop(&owner.sk_device, &group_id, &owner_ek)
                        .unwrap(),
                    initial_device_is_host: false,
                    initial_device_wrap: owner_wrap.clone(),
                    recovery_wrap: rec_wrap,
                    key_commit,
                    directory: enc_dir,
                    min_sig_alg: SigAlg::Ed25519,
                    min_wrap_alg: WrapAlg::X25519MlKem768,
                    freshness_attestation: sign_genesis_freshness_attestation(
                        &rec_bundle.sk_recovery,
                        group_id,
                        now - 60,
                    )
                    .unwrap(),
                    owner_ek_hash: None,
                })),
            }
            .sign(&owner_sk)
            .unwrap();

            let client = RegistryClient::new(reg_url.clone(), true).unwrap();
            let owner_upload =
                WrapUpload::from_wrapped_gmk(1, 1, &owner.pk_device, &owner_wrap).unwrap();
            client
                .create_pen(&owner_sk, &genesis, &[owner_upload], None)
                .await
                .unwrap();

            let mut state = AuthorityState::from_genesis(genesis).unwrap();
            for (node, ek) in [
                (&bot_a, &bot_a_ek),
                (&waker_1, &waker_1_ek),
                (&waker_2, &waker_2_ek),
            ] {
                let wrap = wrap_gmk(&gmk, ek, &group_id, 1, 1, &node.pk_device).unwrap();
                let add = UnsignedLogEntry {
                    protocol_version: PROTOCOL_VERSION,
                    group_id,
                    seq: state.head_seq() + 1,
                    prev_hash: state.head_hash(),
                    owner_epoch: 1,
                    recovery_epoch: 1,
                    author: owner_sk.public_key(),
                    co_signer: None,
                    sig_alg: SigAlg::Ed25519,
                    wrap_alg: Some(WrapAlg::X25519MlKem768),
                    op: LogOp::AddDevice(Box::new(AddDeviceOp {
                        device_pubkey: node.pk_device,
                        device_key_alg: SigAlg::Ed25519,
                        device_ek: ek.clone(),
                        device_pop: sign_device_pop(&node.sk_device, &group_id, ek).unwrap(),
                        is_host: false,
                        device_wrap: wrap.clone(),
                    })),
                }
                .sign(&owner_sk)
                .unwrap();
                state.apply_entry(add.clone(), None).unwrap();
                let upload = WrapUpload::from_wrapped_gmk(1, 1, &node.pk_device, &wrap).unwrap();
                client
                    .append_entry(&owner_sk, &group_id, &add, None, &[upload])
                    .await
                    .unwrap();
            }

            let signed_dir =
                SignedDirectorySnapshot::sign(&owner_sk, group_id, 1, 1, 1, &gmk, &dir).unwrap();
            client
                .put_directory(
                    &group_id,
                    &owner_sk,
                    &signed_dir.to_canonical_cbor().unwrap(),
                )
                .await
                .unwrap();

            for node in [&owner, &bot_a, &waker_1, &waker_2] {
                let mut store = ClientStore::open(node.state_dir.clone()).unwrap();
                let mut rec = PenClientRecord::new_active(
                    group_id,
                    state.genesis_hash(),
                    pen_slug.clone(),
                    "pens.example".to_owned(),
                    node.pk_device,
                    owner_sk.public_key(),
                    rec_bundle.pk_recovery,
                    1,
                    1,
                    1,
                    state.head_seq(),
                    state.head_hash(),
                    reg_url.clone(),
                    vec![Url::parse("https://relay.example").unwrap()],
                    None,
                );
                rec.record_verified_authority_head(&state);
                rec.directory = Some(dir.clone());
                rec.directory_seq = 1;
                store.upsert_pen(rec).unwrap();
                store.save_pen_authority_log(&state).unwrap();
            }

            Self {
                root,
                _registry: registry,
                reg_url,
                group_id,
                pen_slug,
                owner_sk,
                pk_recovery: rec_bundle.pk_recovery,
                ek_recovery: rec_bundle.ek_recovery,
                owner,
                bot_a,
                waker_1,
                waker_2,
                state,
                dir,
            }
        }

        async fn sync_waker_inbox(&self, node: &NodeCtx, now_unix: i64) -> usize {
            let mut store = ClientStore::open(node.state_dir.clone()).unwrap();
            let kc = open_hot_keychain(&node.state_dir).unwrap();
            let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
            let (st, _) = sync_authority_state_from_registry(
                &mut store,
                &client,
                &node.sk_device,
                &self.group_id,
            )
            .await
            .unwrap();
            let _gmk = load_or_unwrap_verified_pen_gmk(
                &mut store,
                &kc,
                &client,
                &node.sk_device,
                &st,
            )
            .await
            .unwrap();
            let hydrated_dir =
                load_or_hydrate_directory(&store, &kc, &st, Some(&client), &node.sk_device)
                    .await
                    .unwrap();
            let mut rec = store.get_pen(&self.group_id).unwrap().clone();
            rec.directory = Some(hydrated_dir);
            store.upsert_pen(rec).unwrap();
            let kp = load_device_hybrid_kem(&kc, self.group_id).unwrap();
            sync_direct_inbox(&client, &store, &st, &node.sk_device, &kp, now_unix)
                .await
                .unwrap()
                .accepted_wake_configs
        }

        async fn revoke_device(&mut self, target_pk: Ed25519PublicKey) {
            let gmk2 = Gmk::generate().unwrap();
            let client = RegistryClient::new(self.reg_url.clone(), true).unwrap();
            let mut wraps: Vec<WrapUpload> = Vec::new();
            for (pk, dev_rec) in self.state.active_devices() {
                if *pk == target_pk {
                    continue;
                }
                let w = wrap_gmk(&gmk2, &dev_rec.ek, &self.group_id, 1, 2, pk).unwrap();
                wraps.push(WrapUpload::from_wrapped_gmk(1, 2, pk, &w).unwrap());
            }
            let rec_wrap = wrap_gmk(
                &gmk2,
                &self.ek_recovery,
                &self.group_id,
                1,
                2,
                &self.pk_recovery,
            )
            .unwrap();
            let enc_dir = encrypt_directory(
                &gmk2,
                &self.group_id,
                1,
                2,
                2,
                &self.owner_sk.public_key(),
                &self.dir,
            )
            .unwrap();
            let revoke = UnsignedLogEntry {
                protocol_version: PROTOCOL_VERSION,
                group_id: self.group_id,
                seq: self.state.head_seq() + 1,
                prev_hash: self.state.head_hash(),
                owner_epoch: 1,
                recovery_epoch: 1,
                author: self.owner_sk.public_key(),
                co_signer: None,
                sig_alg: SigAlg::Ed25519,
                wrap_alg: Some(WrapAlg::X25519MlKem768),
                op: LogOp::RevokeDevice(Box::new(RevokeDeviceOp {
                    device_pubkey: target_pk,
                    gmk_epoch: 2,
                    key_commit: compute_key_commit(&self.group_id, 1, 2, &gmk2),
                    recovery_wrap: rec_wrap,
                    directory: enc_dir,
                    additional_device_pubkeys: BTreeSet::new(),
                })),
            }
            .sign(&self.owner_sk)
            .unwrap();
            self.state.apply_entry(revoke.clone(), None).unwrap();
            client
                .append_entry(&self.owner_sk, &self.group_id, &revoke, None, &wraps)
                .await
                .unwrap();
            let signed_dir = SignedDirectorySnapshot::sign(
                &self.owner_sk,
                self.group_id,
                1,
                2,
                2,
                &gmk2,
                &self.dir,
            )
            .unwrap();
            client
                .put_directory(
                    &self.group_id,
                    &self.owner_sk,
                    &signed_dir.to_canonical_cbor().unwrap(),
                )
                .await
                .unwrap();
        }
    }

    #[test]
    fn wake_config_file_hardening_rejects_unsafe_perms_symlink_oversize_unknown_depth_and_leaks_zero_secrets() {
        let dir = unique_tmp_dir("wake-cfg-hardening");
        let now = 1_760_000_000i64;
        let ctx = make_ctx(&dir, false);

        // 1. Missing file fails closed.
        let mut io = ScriptedWakeIo::non_interactive();
        let mut adapter = ApproveIoWakeAdapter {
            inner: &mut io,
            stdin_config: None,
        };
        let err = load_or_prompt_wake_config(&ctx, Some(&dir.join("missing.json")), now, &mut adapter)
            .expect_err("missing file must fail");
        assert!(err.to_string().contains("not found"));

        // 2. Valid 0600 file parses cleanly.
        let valid_json = serde_json::json!({
            "target_url": format!("https://hooks.cfg.example/v1/{CANARY_PATH_1}?{CANARY_QUERY}"),
            "authorization": CANARY_AUTH,
            "accept": CANARY_ACCEPT,
            "static_body": { "msg": CANARY_BODY },
            "min_interval_secs": 45,
            "max_per_day": 80,
            "expires_in_days": 30
        })
        .to_string();
        let cfg_path = dir.join("hook.json");
        atomic_write_private(&cfg_path, valid_json.as_bytes()).unwrap();
        let ok = load_or_prompt_wake_config(&ctx, Some(&cfg_path), now, &mut adapter)
            .expect("0600 valid config must parse");
        assert_eq!(ok.parsed_url.url_host, "hooks.cfg.example");
        assert_eq!(ok.min_interval_secs, 45);
        assert_eq!(ok.max_per_day, 80);
        assert_eq!(ok.expires_at_unix, now + 30 * 86_400);
        assert_no_canaries("ValidatedWakeConfig Debug", &format!("{ok:?}"));

        // 3. Unix 0644 permissions and symlinks fail closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(
                load_or_prompt_wake_config(&ctx, Some(&cfg_path), now, &mut adapter).is_err(),
                "0644 config file must be rejected"
            );
            std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600)).unwrap();

            let link_path = dir.join("hook-link.json");
            symlink(&cfg_path, &link_path).unwrap();
            assert!(
                load_or_prompt_wake_config(&ctx, Some(&link_path), now, &mut adapter).is_err(),
                "symlink config file must be rejected"
            );
        }

        // 4. Oversize > 8192 B fails closed (file & stdin).
        let huge = format!(
            "{{\"target_url\":\"https://hooks.cfg.example/{}\"}}",
            "a".repeat(MAX_WAKE_CONFIG_FILE_BYTES + 16)
        );
        let huge_path = dir.join("huge.json");
        atomic_write_private(&huge_path, huge.as_bytes()).unwrap();
        assert!(load_or_prompt_wake_config(&ctx, Some(&huge_path), now, &mut adapter).is_err());

        let mut io_stdin = ScriptedWakeIo::non_interactive();
        let mut stdin_adapter = ApproveIoWakeAdapter {
            inner: &mut io_stdin,
            stdin_config: Some(huge.as_bytes()),
        };
        assert!(
            load_or_prompt_wake_config(&ctx, Some(Path::new("-")), now, &mut stdin_adapter)
                .is_err()
        );

        // 5. Unknown JSON field fails closed WITHOUT leaking canaries!
        let unknown_field = format!(
            "{{\"target_url\":\"https://hooks.cfg.example/v1/{CANARY_PATH_1}\",\"authorization\":\"{CANARY_AUTH}\",\"extra_bad_field\":\"{CANARY_BODY}\"}}"
        );
        let err = parse_and_validate_wake_config_json(
            Zeroizing::new(unknown_field.into_bytes()),
            now,
        )
        .expect_err("unknown field must fail")
        .to_string();
        assert_eq!(err, INVALID_WAKE_CONFIG_JSON_ERR);
        assert_no_canaries("unknown field error", &err);

        // 6. Malformed JSON with secrets fails closed WITHOUT leaking canaries!
        let malformed = format!("{{\"target_url\":\"https://hooks.cfg.example/{CANARY_PATH_1}\",\"authorization\":\"{CANARY_AUTH}\"");
        let err = parse_and_validate_wake_config_json(Zeroizing::new(malformed.into_bytes()), now)
            .expect_err("malformed JSON must fail")
            .to_string();
        assert_no_canaries("malformed JSON error", &err);

        // 7. Depth > 17 rejected fail-closed!
        let deep_open = "{\"a\":".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH + 1);
        let deep_close = "}".repeat(MAX_WAKE_STATIC_BODY_JSON_DEPTH + 1);
        let too_deep = format!(
            "{{\"target_url\":\"https://hooks.cfg.example/v1/ok\",\"static_body\":{deep_open}1{deep_close}}}"
        );
        assert!(
            parse_and_validate_wake_config_json(Zeroizing::new(too_deep.into_bytes()), now)
                .is_err(),
            "nesting depth > 17 must fail closed"
        );

        // 8. Mutually exclusive expiry fields and bounds.
        let both_exp = format!(
            "{{\"target_url\":\"https://hooks.cfg.example/v1/ok\",\"expires_in_days\":10,\"expires_at_unix\":{}}}",
            now + 86_400
        );
        assert!(
            parse_and_validate_wake_config_json(Zeroizing::new(both_exp.into_bytes()), now)
                .is_err()
        );
        let exp_too_far = format!(
            "{{\"target_url\":\"https://hooks.cfg.example/v1/ok\",\"expires_at_unix\":{}}}",
            now + MAX_WAKE_CONFIG_TTL_SECS + 1
        );
        assert!(
            parse_and_validate_wake_config_json(Zeroizing::new(exp_too_far.into_bytes()), now)
                .is_err()
        );
        let exp_days_366 =
            r#"{"target_url":"https://hooks.cfg.example/v1/ok","expires_in_days":366}"#;
        assert!(
            parse_and_validate_wake_config_json(
                Zeroizing::new(exp_days_366.as_bytes().to_vec()),
                now
            )
            .is_err()
        );

        // 9. Non-interactive without --config-file fails closed; interactive TTY prompts with no-echo succeed.
        let mut non_int = ScriptedWakeIo::non_interactive();
        let mut non_int_adapter = ApproveIoWakeAdapter {
            inner: &mut non_int,
            stdin_config: None,
        };
        assert!(load_or_prompt_wake_config(&ctx, None, now, &mut non_int_adapter).is_err());

        let mut tty_io = ScriptedWakeIo::interactive(
            &[CANARY_ACCEPT, &format!("{{\"k\":\"{CANARY_BODY}\"}}"), "90", "40", "14"],
            &[
                &format!("https://hooks.tty.example/v1/{CANARY_PATH_1}?{CANARY_QUERY}"),
                CANARY_AUTH,
            ],
        );
        let mut tty_adapter = ApproveIoWakeAdapter {
            inner: &mut tty_io,
            stdin_config: None,
        };
        let prompted = load_or_prompt_wake_config(&ctx, None, now, &mut tty_adapter)
            .expect("interactive TTY prompt must succeed");
        assert_eq!(prompted.parsed_url.url_host, "hooks.tty.example");
        assert_eq!(prompted.min_interval_secs, 90);
        assert_eq!(prompted.max_per_day, 40);
        assert_eq!(prompted.expires_at_unix, now + 14 * 86_400);
        assert_eq!(tty_io.secret_no_echo_calls, 2);
        assert_no_canaries("interactive prompts stderr", &tty_io.prompts);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wake_consent_flow_enforces_host_pinning_punycode_disclosures_and_peer_published_guard() {
        let fx = WakeE2eFixture::setup("wake-consent").await;
        let now = unix_now_secs();
        let puny_host = "xn--bcher-kva.example";
        let puny_url = format!("https://{puny_host}/v1/{CANARY_PATH_1}?{CANARY_QUERY}");

        // Bot publishes a punycode wake hook to waker_1.
        let cfg_json = serde_json::json!({
            "target_url": puny_url,
            "authorization": CANARY_AUTH,
            "accept": CANARY_ACCEPT,
            "static_body": { "k": CANARY_BODY },
            "min_interval_secs": 60,
            "max_per_day": 100
        })
        .to_string();
        let bot_ctx = make_ctx(&fx.bot_a.state_dir, false);
        let mut pub_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(PathBuf::from("-")),
            },
            now,
            &mut pub_io,
            Some(cfg_json.as_bytes()),
        )
        .await
        .expect("bot publish punycode hook");
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now).await, 1);

        let waker_ctx = make_ctx(&fx.waker_1.state_dir, false);

        // 1. `trust --yes` WITHOUT `--host` MUST fail closed.
        let mut io = ScriptedWakeIo::non_interactive();
        let err = execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: None,
                yes: true,
                min_interval: None,
                max_per_day: None,
            },
            now,
            &mut io,
        )
        .expect_err("trust --yes without --host must fail");
        assert!(err.to_string().contains("--host"));

        // 2. `trust --yes --host wrong.example` MUST fail closed.
        let mut io = ScriptedWakeIo::non_interactive();
        let err = execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: Some("wrong.example".to_owned()),
                yes: true,
                min_interval: None,
                max_per_day: None,
            },
            now,
            &mut io,
        )
        .expect_err("wrong --host must fail");
        assert!(err.to_string().contains("does not match"));

        // 3. Interactive wrong typed host cancels and leaves PendingConsent.
        let mut io = ScriptedWakeIo::interactive(&["other.example"], &[]);
        let err = execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: None,
                yes: false,
                min_interval: None,
                max_per_day: None,
            },
            now,
            &mut io,
        )
        .expect_err("wrong interactive host must cancel");
        assert!(err.to_string().contains("canceled"));
        // Verbatim punycode + fingerprint + egress-IP + multi-tenant disclosures displayed!
        assert!(io.prompts.contains(&format!("Destination:      https://{puny_host}")));
        assert!(io.prompts.contains("Path fingerprint: path#"));
        assert!(io.prompts.contains("public egress IP address and wake timestamps (never message content)"));
        assert!(io.prompts.contains("On shared multi-tenant hosts (e.g. api.github.com), same-host rotations signed by this bot key can target a different path or tenant on xn--bcher-kva.example without re-prompting."));
        assert_no_canaries("trust interactive prompt", &io.prompts);

        // 4. Interactive exact punycode host succeeds.
        let mut io = ScriptedWakeIo::interactive(&[puny_host], &[]);
        execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: None,
                yes: false,
                min_interval: Some(120),
                max_per_day: Some(40),
            },
            now,
            &mut io,
        )
        .expect("interactive exact punycode trust must succeed");
        assert_no_canaries("trust interactive output", &io.output);
        assert!(io.output.contains("fingerprint: path#"));

        // 5. `trust --yes --host <puny_host>` STILL prints disclosure to stderr when !ctx.json.
        let mut io = ScriptedWakeIo::non_interactive();
        execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: Some(puny_host.to_owned()),
                yes: true,
                min_interval: None,
                max_per_day: None,
            },
            now,
            &mut io,
        )
        .expect("non-interactive trust --yes --host must succeed");
        assert!(io.prompts.contains("public egress IP address"));
        assert!(io.prompts.contains("On shared multi-tenant hosts"));
        assert_no_canaries("trust --yes stderr", &io.prompts);
        assert_no_canaries("trust --yes stdout", &io.output);

        // 6. `set` refuses overwriting an active PeerPublished binding!
        let mut io = ScriptedWakeIo::non_interactive();
        let err = execute_wake_set_with_io(
            &waker_ctx,
            WakeSetOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                config_file: Some(PathBuf::from("-")),
                yes: true,
            },
            now,
            &mut io,
            Some(cfg_json.as_bytes()),
        )
        .expect_err("set must refuse overwriting active PeerPublished binding");
        assert!(err.to_string().contains("peer-published"));

        // 7. `set` on another device with `--config-file -` WITHOUT `--yes` MUST fail closed;
        //    with `--yes` succeeds and prints disclosure to stderr when !ctx.json!
        let mut io = ScriptedWakeIo::interactive(&[], &[]);
        assert!(
            execute_wake_set_with_io(
                &waker_ctx,
                WakeSetOptions {
                    peer: "@waker2/box2".to_owned(),
                    pen: Some(fx.pen_slug.clone()),
                    config_file: Some(PathBuf::from("-")),
                    yes: false,
                },
                now,
                &mut io,
                Some(cfg_json.as_bytes()),
            )
            .is_err(),
            "set --config-file - without --yes must fail closed"
        );

        let mut io = ScriptedWakeIo::non_interactive();
        execute_wake_set_with_io(
            &waker_ctx,
            WakeSetOptions {
                peer: "@waker2/box2".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                config_file: Some(PathBuf::from("-")),
                yes: true,
            },
            now,
            &mut io,
            Some(cfg_json.as_bytes()),
        )
        .expect("set --config-file - --yes must succeed");
        assert!(io.prompts.contains("public egress IP address"));
        assert!(io.prompts.contains("On shared multi-tenant hosts"));
        assert!(io.output.contains("fingerprint: path#"));
        assert_no_canaries("set --yes stderr", &io.prompts);
        assert_no_canaries("set --yes stdout", &io.output);
    }

    #[tokio::test]
    async fn wake_cli_e2e_lifecycle_and_zero_canary_leakage_audit() {
        let mut fx = WakeE2eFixture::setup("wake-e2e").await;
        let host = "hooks.wake-e2e.example";
        let server = LoopbackTlsWebhookServer::start(host, 200).await;
        let executor = server.executor();
        let now = unix_now_secs();

        let cfg1_path = fx.root.join("cfg1.json");
        let cfg1_json = serde_json::json!({
            "target_url": format!("https://{host}/v1/{CANARY_PATH_1}?{CANARY_QUERY}"),
            "authorization": CANARY_AUTH,
            "accept": CANARY_ACCEPT,
            "static_body": { "wake": CANARY_BODY },
            "min_interval_secs": 60,
            "max_per_day": 50,
            "expires_in_days": 90
        })
        .to_string();
        atomic_write_private(&cfg1_path, cfg1_json.as_bytes()).unwrap();

        let bot_ctx = make_ctx(&fx.bot_a.state_dir, false);
        let bot_ctx_json = make_ctx(&fx.bot_a.state_dir, true);
        let waker_ctx = make_ctx(&fx.waker_1.state_dir, false);
        let waker_ctx_json = make_ctx(&fx.waker_1.state_dir, true);

        // 1. `publish` rejects bare `@handle` and self-targeting BEFORE allocating `config_seq`.
        for bad_to in ["@waker1", "@bota/worker-a"] {
            let mut io = ScriptedWakeIo::non_interactive();
            let err = execute_wake_publish_with_io(
                &bot_ctx,
                WakePublishOptions {
                    pen: Some(fx.pen_slug.clone()),
                    to: vec![bad_to.to_owned()],
                    config_file: Some(cfg1_path.clone()),
                },
                now,
                &mut io,
                None,
            )
            .await
            .expect_err("invalid --to must fail closed");
            assert_no_canaries("publish bad --to err", &err.to_string());
        }
        assert_eq!(
            load_pen_wakes_summary_readonly(&fx.bot_a.state_dir, &fx.group_id)
                .unwrap()
                .last_published_config_seq,
            0,
            "failed --to resolution must not advance config_seq"
        );

        // 2. `bot_a` publishes to waker_1 and waker_2 (seq=1).
        let mut pub_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned(), "@waker2/box2".to_owned()],
                config_file: Some(cfg1_path.clone()),
            },
            now,
            &mut pub_io,
            None,
        )
        .await
        .expect("bot publish seq=1");
        assert!(pub_io.output.contains(&format!("destination: https://{host}")));
        assert!(pub_io.output.contains("fingerprint: path#"));
        assert_no_canaries("publish stdout", &pub_io.output);
        assert_no_canaries("publish stderr", &pub_io.prompts);

        // 3. `waker_1` syncs direct inbox -> receives PendingConsent binding.
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now).await, 1);

        // 4. `waker_1` runs `list` (human & JSON) -> pending_consent, path_changed=false.
        let mut list_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut list_io,
        )
        .unwrap();
        assert!(list_io.output.contains("pending_consent"));
        assert!(list_io.output.contains("fingerprint: path#"));
        assert!(!list_io.output.contains("(changed)"));
        assert_no_canaries("list human", &list_io.output);

        let mut list_json_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut list_json_io,
        )
        .unwrap();
        assert_no_canaries("list json", &list_json_io.output);
        let list_v: serde_json::Value = serde_json::from_str(&list_json_io.output).unwrap();
        assert_eq!(list_v["bindings"][0]["state"], "pending_consent");
        assert_eq!(list_v["bindings"][0]["path_changed"], false);

        // 5. `waker_1` runs `test` while PendingConsent -> FAILS CLOSED with 0 HTTP calls!
        let mut test_pending_io = ScriptedWakeIo::non_interactive();
        let err = execute_wake_test_with_io(
            &waker_ctx,
            WakeTestOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
            },
            &executor,
            now,
            &mut test_pending_io,
        )
        .await
        .expect_err("test on PendingConsent must fail closed");
        assert!(err.to_string().contains("pending consent"));
        assert_no_canaries("test pending err", &err.to_string());
        assert_eq!(server.requests().len(), 0, "PendingConsent MUST fire 0 HTTP calls");

        // 6. `waker_1` trusts `@bota/worker-a` and runs `test` -> live loopback HTTPS 200 OK!
        let mut trust_io = ScriptedWakeIo::non_interactive();
        execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: Some(host.to_owned()),
                yes: true,
                min_interval: None,
                max_per_day: None,
            },
            now,
            &mut trust_io,
        )
        .unwrap();
        assert_no_canaries("trust stdout", &trust_io.output);
        assert_no_canaries("trust stderr", &trust_io.prompts);

        let mut test_ok_io = ScriptedWakeIo::non_interactive();
        execute_wake_test_with_io(
            &waker_ctx_json,
            WakeTestOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
            },
            &executor,
            now,
            &mut test_ok_io,
        )
        .await
        .expect("wake test 200 OK must succeed");
        assert_no_canaries("test ok json", &test_ok_io.output);
        let test_v: serde_json::Value = serde_json::from_str(&test_ok_io.output).unwrap();
        assert_eq!(test_v["ok"], true);
        assert_eq!(test_v["status_class"], "ok");
        assert_eq!(test_v["http_status"], 200);
        let reqs = server.requests();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].method, "POST");
        assert_eq!(reqs[0].uri, format!("/v1/{CANARY_PATH_1}?{CANARY_QUERY}"));
        assert_eq!(reqs[0].user_agent.as_deref(), Some("hogman-wake/1"));
        assert_eq!(reqs[0].content_type.as_deref(), Some("application/json"));
        assert_eq!(reqs[0].authorization.as_deref(), Some(CANARY_AUTH));
        assert_eq!(reqs[0].accept.as_deref(), Some(CANARY_ACCEPT));
        assert!(String::from_utf8_lossy(&reqs[0].body).contains(CANARY_BODY));

        // 7. Rotate same-host path (`CANARY_PATH_2`) -> seq=2 -> `list` & `status` show `(changed)`!
        let cfg2_json = serde_json::json!({
            "target_url": format!("https://{host}/v1/{CANARY_PATH_2}?{CANARY_QUERY}"),
            "authorization": CANARY_AUTH,
            "accept": CANARY_ACCEPT,
            "static_body": { "wake": CANARY_BODY },
            "min_interval_secs": 60,
            "max_per_day": 50
        })
        .to_string();
        let mut pub2_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx_json,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(PathBuf::from("-")),
            },
            now + 10,
            &mut pub2_io,
            Some(cfg2_json.as_bytes()),
        )
        .await
        .expect("rotate publish seq=2");
        assert_no_canaries("publish2 json", &pub2_io.output);
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 10).await, 1);

        let expected_fp2 = compute_wake_path_fp(
            &fx.group_id,
            &fx.bot_a.pk_device,
            &format!("/v1/{CANARY_PATH_2}?{CANARY_QUERY}"),
        );
        let mut list2_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 10,
            &mut list2_io,
        )
        .unwrap();
        assert!(
            list2_io
                .output
                .contains(&format!("fingerprint: path#{expected_fp2} (changed)")),
            "list must show changed path fingerprint:\n{}",
            list2_io.output
        );
        assert_no_canaries("list2 human", &list2_io.output);

        let mut status_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &waker_ctx,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 10,
            &mut status_io,
        )
        .unwrap();
        assert!(
            status_io
                .output
                .contains(&format!("fingerprint: path#{expected_fp2} (changed)")),
            "status must show changed path fingerprint:\n{}",
            status_io.output
        );
        assert_no_canaries("status human", &status_io.output);

        // 8. Trip circuit breaker via 3 consecutive HTTP 401 responses, then clear via `wake test` 200 OK!
        server.set_status(401);
        for i in 1..=3 {
            let t = now + 100 * i;
            let mut fail_io = ScriptedWakeIo::non_interactive();
            let err = execute_wake_test_with_io(
                &waker_ctx_json,
                WakeTestOptions {
                    peer: "@bota/worker-a".to_owned(),
                    pen: Some(fx.pen_slug.clone()),
                },
                &executor,
                t,
                &mut fail_io,
            )
            .await
            .expect_err("HTTP 401 test must return Err");
            assert_no_canaries("test 401 err", &err.to_string());
            assert_no_canaries("test 401 json", &fail_io.output);
        }
        let mut st_broken_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &waker_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 350,
            &mut st_broken_io,
        )
        .unwrap();
        let st_broken_v: serde_json::Value = serde_json::from_str(&st_broken_io.output).unwrap();
        assert_eq!(st_broken_v["counts"]["paused_circuit_breaker"], 1);

        server.set_status(200);
        let mut clear_io = ScriptedWakeIo::non_interactive();
        execute_wake_test_with_io(
            &waker_ctx_json,
            WakeTestOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
            },
            &executor,
            now + 400,
            &mut clear_io,
        )
        .await
        .expect("wake test 200 OK clears circuit breaker");
        assert_no_canaries("test clear json", &clear_io.output);
        let clear_v: serde_json::Value = serde_json::from_str(&clear_io.output).unwrap();
        assert_eq!(clear_v["previous_state"], "paused_circuit_breaker");
        assert_eq!(clear_v["new_state"], "trusted");
        assert_eq!(clear_v["circuit_breaker_cleared"], true);

        // 9. Owner revokes `waker_2` -> `bot_a` syncs (Layer-0 + GMK unwrap + directory) ->
        //    `status` emits Design v2.1 §4.2 warning -> subsequent `publish` prunes stale
        //    revoked `waker_2` while preserving monotonic seq=3!
        fx.revoke_device(fx.waker_2.pk_device).await;
        {
            let mut bot_store = ClientStore::open(fx.bot_a.state_dir.clone()).unwrap();
            let bot_kc = open_hot_keychain(&fx.bot_a.state_dir).unwrap();
            let reg_client = RegistryClient::new(fx.reg_url.clone(), true).unwrap();
            let (st, _) = sync_authority_state_from_registry(
                &mut bot_store,
                &reg_client,
                &fx.bot_a.sk_device,
                &fx.group_id,
            )
            .await
            .unwrap();
            let _gmk = load_or_unwrap_verified_pen_gmk(
                &mut bot_store,
                &bot_kc,
                &reg_client,
                &fx.bot_a.sk_device,
                &st,
            )
            .await
            .unwrap();
            let hydrated_dir = load_or_hydrate_directory(
                &bot_store,
                &bot_kc,
                &st,
                Some(&reg_client),
                &fx.bot_a.sk_device,
            )
            .await
            .unwrap();
            let mut bot_rec = bot_store.get_pen(&fx.group_id).unwrap().clone();
            bot_rec.directory = Some(hydrated_dir);
            bot_rec.directory_seq = 2;
            bot_store.upsert_pen(bot_rec).unwrap();
        }

        let mut bot_status_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &bot_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 450,
            &mut bot_status_io,
        )
        .unwrap();
        assert!(
            bot_status_io
                .prompts
                .contains("WARNING: Previously authorized waker @waker2/box2"),
            "bot status must warn about revoked published_waker on stderr:\n{}",
            bot_status_io.prompts
        );
        let bot_st_v: serde_json::Value = serde_json::from_str(&bot_status_io.output).unwrap();
        assert_eq!(bot_st_v["revoked_published_wakers"].as_array().unwrap().len(), 1);
        assert_no_canaries("bot status json", &bot_status_io.output);

        let mut pub3_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx_json,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(PathBuf::from("-")),
            },
            now + 460,
            &mut pub3_io,
            Some(cfg2_json.as_bytes()),
        )
        .await
        .expect("publish seq=3 prunes revoked waker_2");
        let pub3_v: serde_json::Value = serde_json::from_str(&pub3_io.output).unwrap();
        assert_eq!(pub3_v["config_seq"], 3);
        assert_eq!(pub3_v["pruned_revoked_wakers"], 1);
        assert!(pub3_io.prompts.contains("Pruned 1 revoked"));
        assert_no_canaries("publish3 json", &pub3_io.output);
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 460).await, 1);

        let mut bot_status_clean_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &bot_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 470,
            &mut bot_status_clean_io,
        )
        .unwrap();
        assert!(bot_status_clean_io.prompts.is_empty());
        let bot_st_clean_v: serde_json::Value =
            serde_json::from_str(&bot_status_clean_io.output).unwrap();
        assert_eq!(
            bot_st_clean_v["revoked_published_wakers"].as_array().unwrap().len(),
            0
        );

        // 10. `bot_a` runs `revoke` (seq=4 Clear) -> rotation reminder on stderr + JSON ->
        //     `waker_1` syncs -> binding cleared & omitted from `list`, preserving seq floor!
        let mut rev_io = ScriptedWakeIo::non_interactive();
        execute_wake_revoke_with_io(
            &bot_ctx_json,
            WakeRevokeOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec![],
            },
            now + 480,
            &mut rev_io,
        )
        .await
        .expect("revoke Clear must succeed");
        assert!(rev_io.prompts.contains("Rotate the trigger URL / bearer token"));
        assert_no_canaries("revoke stderr", &rev_io.prompts);
        assert_no_canaries("revoke json", &rev_io.output);
        let rev_v: serde_json::Value = serde_json::from_str(&rev_io.output).unwrap();
        assert_eq!(rev_v["config_seq"], 4);
        assert_eq!(rev_v["rotation_reminder"], true);
        assert_eq!(rev_v["cleared"].as_array().unwrap().len(), 1);

        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 480).await, 1);
        let mut list_after_clear_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 480,
            &mut list_after_clear_io,
        )
        .unwrap();
        let list_cleared_v: serde_json::Value =
            serde_json::from_str(&list_after_clear_io.output).unwrap();
        assert_eq!(list_cleared_v["bindings"].as_array().unwrap().len(), 0);
        let raw_waker = load_pen_wakes_readonly(&fx.waker_1.state_dir, &fx.group_id).unwrap();
        let cleared_rec = raw_waker
            .bindings
            .get(&fx.bot_a.pk_device.to_hex())
            .unwrap();
        assert_eq!(cleared_rec.state, WakeBindingState::Cleared);
        assert!(cleared_rec.secrets.is_none());
        assert_eq!(cleared_rec.last_seen_config_seq, 4);

        // 11. `remove` (including offline/revoked fallback) and `remove --all` preserve floors!
        let mut set_io = ScriptedWakeIo::non_interactive();
        execute_wake_set_with_io(
            &waker_ctx,
            WakeSetOptions {
                peer: "@owner/owner-box".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                config_file: Some(cfg1_path.clone()),
                yes: true,
            },
            now + 490,
            &mut set_io,
            None,
        )
        .expect("set manual binding for owner");
        let mut rem_single_io = ScriptedWakeIo::non_interactive();
        execute_wake_remove_with_io(
            &waker_ctx_json,
            WakeRemoveOptions {
                peer: Some(fx.owner.pk_device.to_hex()),
                pen: Some(fx.pen_slug.clone()),
                all: false,
            },
            now + 495,
            &mut rem_single_io,
        )
        .expect("remove single binding by 64-hex");
        let rem_single_v: serde_json::Value =
            serde_json::from_str(&rem_single_io.output).unwrap();
        assert_eq!(rem_single_v["removed"], true);
        assert_no_canaries("remove single json", &rem_single_io.output);

        // Re-add manual binding and run `remove --all` -> preserves bot_a seq=4 floor!
        let mut set_io2 = ScriptedWakeIo::non_interactive();
        execute_wake_set_with_io(
            &waker_ctx,
            WakeSetOptions {
                peer: "@owner/owner-box".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                config_file: Some(cfg1_path.clone()),
                yes: true,
            },
            now + 500,
            &mut set_io2,
            None,
        )
        .unwrap();
        let mut rem_all_io = ScriptedWakeIo::non_interactive();
        execute_wake_remove_with_io(
            &waker_ctx_json,
            WakeRemoveOptions {
                peer: None,
                pen: Some(fx.pen_slug.clone()),
                all: true,
            },
            now + 505,
            &mut rem_all_io,
        )
        .expect("remove --all");
        let rem_all_v: serde_json::Value = serde_json::from_str(&rem_all_io.output).unwrap();
        assert_eq!(rem_all_v["removed_count"], 1);
        let after_rem_all = load_pen_wakes_readonly(&fx.waker_1.state_dir, &fx.group_id).unwrap();
        assert_eq!(
            after_rem_all
                .bindings
                .get(&fx.bot_a.pk_device.to_hex())
                .unwrap()
                .last_seen_config_seq,
            4
        );
        // Bot's own `last_published_config_seq` floor (4) also survived revoke!
        let bot_after = load_pen_wakes_summary_readonly(&fx.bot_a.state_dir, &fx.group_id).unwrap();
        assert_eq!(bot_after.last_published_config_seq, 4);

        // 12. Host change transitions `Trusted` -> `ReconsentRequired`, and `list` displays
        //     `pinned: https://<old> -> pending: https://<new>` with `fingerprint: path#...`!
        let alt_host = "hooks-alt.wake-e2e.example";
        let cfg_alt_json = serde_json::json!({
            "target_url": format!("https://{alt_host}/v2/{CANARY_PATH_1}?{CANARY_QUERY}"),
            "authorization": CANARY_AUTH,
            "static_body": { "wake": CANARY_BODY },
            "min_interval_secs": 60,
            "max_per_day": 50
        })
        .to_string();
        // Re-publish original host -> trust -> publish new host -> verify ReconsentRequired display.
        let mut pub5_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx_json,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(cfg1_path.clone()),
            },
            now + 510,
            &mut pub5_io,
            None,
        )
        .await
        .expect("republish seq=5");
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 510).await, 1);
        let mut trust5_io = ScriptedWakeIo::non_interactive();
        execute_wake_trust_with_io(
            &waker_ctx,
            WakeTrustOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
                host: Some(host.to_owned()),
                yes: true,
                min_interval: None,
                max_per_day: None,
            },
            now + 510,
            &mut trust5_io,
        )
        .unwrap();
        let mut pub6_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx_json,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(PathBuf::from("-")),
            },
            now + 520,
            &mut pub6_io,
            Some(cfg_alt_json.as_bytes()),
        )
        .await
        .expect("host change publish seq=6");
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 520).await, 1);

        let mut list_reconsent_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 520,
            &mut list_reconsent_io,
        )
        .unwrap();
        assert!(
            list_reconsent_io
                .output
                .contains(&format!("pinned: https://{host} -> pending: https://{alt_host}")),
            "list must show pinned -> pending on ReconsentRequired:\n{}",
            list_reconsent_io.output
        );
        assert!(list_reconsent_io.output.contains("fingerprint: path#"));
        assert_no_canaries("list reconsent human", &list_reconsent_io.output);

        // `test` on ReconsentRequired MUST fail closed with 0 additional HTTP requests!
        let reqs_before = server.requests().len();
        let mut test_reconsent_io = ScriptedWakeIo::non_interactive();
        let err = execute_wake_test_with_io(
            &waker_ctx,
            WakeTestOptions {
                peer: "@bota/worker-a".to_owned(),
                pen: Some(fx.pen_slug.clone()),
            },
            &executor,
            now + 600,
            &mut test_reconsent_io,
        )
        .await
        .expect_err("test on ReconsentRequired must fail closed");
        assert!(err.to_string().contains("re-consent"));
        assert_eq!(server.requests().len(), reqs_before);

        // 13. `publish` rejects already-revoked waker (`@waker2/box2`) BEFORE allocating seq!
        let seq_before = load_pen_wakes_summary_readonly(&fx.bot_a.state_dir, &fx.group_id)
            .unwrap()
            .last_published_config_seq;
        let mut pub_rev_io = ScriptedWakeIo::non_interactive();
        assert!(
            execute_wake_publish_with_io(
                &bot_ctx,
                WakePublishOptions {
                    pen: Some(fx.pen_slug.clone()),
                    to: vec!["@waker2/box2".to_owned()],
                    config_file: Some(cfg1_path.clone()),
                },
                now + 610,
                &mut pub_rev_io,
                None,
            )
            .await
            .is_err(),
            "publish to revoked waker must fail closed"
        );
        assert_eq!(
            load_pen_wakes_summary_readonly(&fx.bot_a.state_dir, &fx.group_id)
                .unwrap()
                .last_published_config_seq,
            seq_before
        );

        // 14. `revoke --to <revoked-waker>` prunes locally when present in `published_wakers`
        //     and `remove` resolves offline/revoked bot via cached directory match!
        record_published_waker_atomic(
            &fx.bot_a.state_dir,
            &fx.group_id,
            &fx.waker_2.pk_device,
            seq_before,
            host,
            now + 610,
        )
        .unwrap();
        let mut rev_revoked_io = ScriptedWakeIo::non_interactive();
        execute_wake_revoke_with_io(
            &bot_ctx_json,
            WakeRevokeOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker2/box2".to_owned()],
            },
            now + 620,
            &mut rev_revoked_io,
        )
        .await
        .expect("revoke --to revoked waker must prune locally");
        let rev_revoked_v: serde_json::Value =
            serde_json::from_str(&rev_revoked_io.output).unwrap();
        assert_eq!(rev_revoked_v["pruned_revoked"].as_array().unwrap().len(), 1);
        assert_eq!(rev_revoked_v["rotation_reminder"], true);
        assert!(rev_revoked_io.prompts.contains("Rotate the trigger URL / bearer token"));

        // Offline/revoked bot fallback for `wake remove @waker2/box2`:
        set_local_manual_wake_atomic(
            &fx.waker_1.state_dir,
            &fx.group_id,
            &fx.waker_2.pk_device,
            LocalManualWakeInput {
                secrets: WakeHookSecrets {
                    target_url: format!("https://{host}/v1/{CANARY_PATH_1}"),
                    authorization: None,
                    accept: None,
                    static_body: br#"{}"#.to_vec(),
                },
                min_interval_secs: 60,
                max_per_day: 50,
                expires_at_unix: Some(now + 86_400),
            },
            now + 620,
        )
        .unwrap();
        let mut rem_revoked_io = ScriptedWakeIo::non_interactive();
        execute_wake_remove_with_io(
            &waker_ctx_json,
            WakeRemoveOptions {
                peer: Some("@waker2/box2".to_owned()),
                pen: Some(fx.pen_slug.clone()),
                all: false,
            },
            now + 625,
            &mut rem_revoked_io,
        )
        .expect("remove revoked bot via cached directory fallback");
        let rem_revoked_v: serde_json::Value =
            serde_json::from_str(&rem_revoked_io.output).unwrap();
        assert_eq!(rem_revoked_v["removed"], true);
    }

    #[tokio::test]
    async fn fric036_wake_list_and_status_surface_published_to_and_last_inbox_poll_secret_free() {
        let fx = WakeE2eFixture::setup("fric036-summary").await;
        let host = "hooks.fric036.example";
        let now = unix_now_secs();

        let cfg_path = fx.root.join("cfg.json");
        let cfg_json = serde_json::json!({
            "target_url": format!("https://{host}/v1/{CANARY_PATH_1}?{CANARY_QUERY}"),
            "authorization": CANARY_AUTH,
            "accept": CANARY_ACCEPT,
            "static_body": { "wake": CANARY_BODY },
            "min_interval_secs": 60,
            "max_per_day": 50,
            "expires_in_days": 30
        })
        .to_string();
        atomic_write_private(&cfg_path, cfg_json.as_bytes()).unwrap();

        let bot_ctx = make_ctx(&fx.bot_a.state_dir, false);
        let bot_ctx_json = make_ctx(&fx.bot_a.state_dir, true);
        let waker_ctx = make_ctx(&fx.waker_1.state_dir, false);
        let waker_ctx_json = make_ctx(&fx.waker_1.state_dir, true);

        // 1. Before any publish or direct-inbox sync: both `bindings` and `published_to` are empty,
        //    `last_inbox_poll_unix` is null, and human `wake list` prints "No wake hooks configured".
        let mut empty_human_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &bot_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut empty_human_io,
        )
        .unwrap();
        assert!(
            empty_human_io.output.contains("No wake hooks configured"),
            "empty bot list must report no wake hooks: {}",
            empty_human_io.output
        );

        let mut empty_waker_list_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut empty_waker_list_io,
        )
        .unwrap();
        let empty_waker_v: serde_json::Value =
            serde_json::from_str(&empty_waker_list_io.output).unwrap();
        assert_eq!(empty_waker_v["bindings"].as_array().unwrap().len(), 0);
        assert_eq!(empty_waker_v["published_to"].as_array().unwrap().len(), 0);
        assert!(empty_waker_v["last_inbox_poll_unix"].is_null());

        let mut empty_waker_status_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &waker_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut empty_waker_status_io,
        )
        .unwrap();
        let empty_status_v: serde_json::Value =
            serde_json::from_str(&empty_waker_status_io.output).unwrap();
        assert!(empty_status_v["last_inbox_poll_unix"].is_null());

        // 2. Even a 0-envelope direct inbox sync persists `last_direct_poll_unix` atomically!
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now).await, 0);
        assert_eq!(
            get_last_direct_poll_unix_readonly(&fx.waker_1.state_dir, &fx.group_id).unwrap(),
            Some(now)
        );
        let mut polled_list_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut polled_list_io,
        )
        .unwrap();
        let polled_list_v: serde_json::Value =
            serde_json::from_str(&polled_list_io.output).unwrap();
        assert_eq!(polled_list_v["last_inbox_poll_unix"], now);

        let mut polled_status_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &waker_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now,
            &mut polled_status_io,
        )
        .unwrap();
        let polled_status_v: serde_json::Value =
            serde_json::from_str(&polled_status_io.output).unwrap();
        assert_eq!(polled_status_v["last_inbox_poll_unix"], now);

        // 3. Bot publishes to waker_1 -> bot has 0 inbound bindings and 1 outbound `published_to`.
        let mut pub_io = ScriptedWakeIo::non_interactive();
        execute_wake_publish_with_io(
            &bot_ctx,
            WakePublishOptions {
                pen: Some(fx.pen_slug.clone()),
                to: vec!["@waker1/box1".to_owned()],
                config_file: Some(cfg_path.clone()),
            },
            now + 5,
            &mut pub_io,
            None,
        )
        .await
        .expect("bot publish succeeds");

        // Bot human `wake list` MUST render `Published wake targets:` and MUST NOT say "No wake hooks configured".
        let mut bot_list_human_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &bot_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 5,
            &mut bot_list_human_io,
        )
        .unwrap();
        assert!(
            bot_list_human_io.output.contains("Published wake targets:"),
            "bot human list must render Published wake targets section:\n{}",
            bot_list_human_io.output
        );
        assert!(
            !bot_list_human_io.output.contains("No wake hooks configured"),
            "bot human list must not say no wake hooks configured when published_to is non-empty:\n{}",
            bot_list_human_io.output
        );
        assert!(bot_list_human_io.output.contains("@waker1/box1"));
        assert!(bot_list_human_io.output.contains(&format!("https://{host}")));
        assert_no_canaries("bot list human", &bot_list_human_io.output);

        // Bot JSON `wake list` includes secret-free `published_to[]` + `last_inbox_poll_unix`.
        let mut bot_list_json_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &bot_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 5,
            &mut bot_list_json_io,
        )
        .unwrap();
        assert_no_canaries("bot list json", &bot_list_json_io.output);
        let bot_list_v: serde_json::Value =
            serde_json::from_str(&bot_list_json_io.output).unwrap();
        assert_eq!(bot_list_v["bindings"].as_array().unwrap().len(), 0);
        let published_arr = bot_list_v["published_to"].as_array().unwrap();
        assert_eq!(published_arr.len(), 1);
        let target = &published_arr[0];
        let expected_waker_hex = fx.waker_1.pk_device.to_hex();
        assert_eq!(target["waker_peer_id"], expected_waker_hex);
        assert_eq!(target["waker_prefix"], &expected_waker_hex[..12]);
        assert_eq!(target["handle"], "waker1");
        assert_eq!(target["device_name"], "box1");
        assert_eq!(target["url_host"], host);
        assert_eq!(target["config_seq"], 1);
        assert_eq!(target["published_at_unix"], now + 5);
        assert!(bot_list_v["last_inbox_poll_unix"].is_null());

        // 4. Waker syncs again at `now + 10` -> receives tag-5 config and advances `last_inbox_poll_unix`.
        assert_eq!(fx.sync_waker_inbox(&fx.waker_1, now + 10).await, 1);
        let mut waker_list_after_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx_json,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 10,
            &mut waker_list_after_io,
        )
        .unwrap();
        assert_no_canaries("waker list json", &waker_list_after_io.output);
        let waker_after_v: serde_json::Value =
            serde_json::from_str(&waker_list_after_io.output).unwrap();
        assert_eq!(waker_after_v["bindings"].as_array().unwrap().len(), 1);
        assert_eq!(waker_after_v["published_to"].as_array().unwrap().len(), 0);
        assert_eq!(waker_after_v["last_inbox_poll_unix"], now + 10);

        let mut waker_status_after_io = ScriptedWakeIo::non_interactive();
        execute_wake_status_with_io(
            &waker_ctx_json,
            WakeStatusOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 10,
            &mut waker_status_after_io,
        )
        .unwrap();
        assert_no_canaries("waker status json", &waker_status_after_io.output);
        let waker_status_v: serde_json::Value =
            serde_json::from_str(&waker_status_after_io.output).unwrap();
        assert_eq!(waker_status_v["last_inbox_poll_unix"], now + 10);

        let mut waker_human_io = ScriptedWakeIo::non_interactive();
        execute_wake_list_with_io(
            &waker_ctx,
            WakeListOptions {
                pen: Some(fx.pen_slug.clone()),
            },
            now + 10,
            &mut waker_human_io,
        )
        .unwrap();
        assert!(!waker_human_io.output.contains("Published wake targets:"));
        assert_no_canaries("waker list human", &waker_human_io.output);
    }
}
