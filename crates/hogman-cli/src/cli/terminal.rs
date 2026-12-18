//! Pure-Rust (`#![forbid(unsafe_code)]`) terminal input/display helpers:
//! - OS hostname discovery sanitized for `DirectorySnapshot` `device_name`
//! - RAII `/bin/stty -echo` guard for no-echo interactive invite key prompts
//! - Defensive display sanitization for terminal output.

use std::io::{self, BufRead, Write};
#[cfg(unix)]
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::bail;
use zeroize::Zeroizing;

use hogman_dag::names::validate_pen_slug;
use hogman_dag::{
    normalize_and_validate_device_name, normalize_member_handle,
    sanitize_default_device_name_from_hostname,
};

use crate::config::HogmanConfig;

use super::approve::ApprovePromptIo;

/// Visibility hint displayed above the interactive `Device name [<default>]:` prompt (`#4675`).
pub const DEVICE_NAME_VISIBILITY_HINT: &str =
    "Visible to pen members in the encrypted directory; press Enter to keep default.";

/// Discovers this machine's hostname using pure-Rust safe fallbacks (`HOSTNAME` / `COMPUTERNAME`
/// env var -> `/etc/hostname` -> `hostname` command -> `"device"`), sanitizing via
/// [`sanitize_default_device_name_from_hostname`] (`^[a-z0-9][a-z0-9-]{0,31}$`).
pub fn default_device_name() -> String {
    let raw = read_hostname_candidate();
    sanitize_default_device_name(raw.as_deref())
}

/// Returns `config.device_name` (normalized) if configured, otherwise [`default_device_name`].
pub fn default_device_name_with_config(config: &HogmanConfig) -> String {
    config
        .normalized_device_name()
        .ok()
        .flatten()
        .unwrap_or_else(default_device_name)
}

pub(crate) fn sanitize_default_device_name(raw: Option<&str>) -> String {
    let Some(candidate) = raw else {
        return "device".to_owned();
    };
    let first_line = candidate.lines().next().unwrap_or("");
    sanitize_default_device_name_from_hostname(first_line)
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

/// Interactive `Your handle:` prompt for `hogman init` / `hogman join`
/// (normalizes & validates via [`normalize_member_handle`]).
pub fn prompt_handle_with_io<IO: ApprovePromptIo>(io: &mut IO) -> anyhow::Result<String> {
    io.write_prompt("Your handle: ")?;
    let Some(line) = io.read_line()? else {
        bail!("canceled (EOF)");
    };
    let entered = strip_line_endings(&line);
    Ok(normalize_member_handle(entered)?)
}

/// Interactive `Device name [<default>]:` prompt (`#4675`):
/// - Displays [`DEVICE_NAME_VISIBILITY_HINT`]
/// - Pressing Enter keeps `default`
/// - Any typed input is strictly validated via [`normalize_and_validate_device_name`]
///   (rejects invalid/over-long inputs; NEVER silently truncates).
pub fn prompt_device_name_with_io<IO: ApprovePromptIo>(
    default: &str,
    io: &mut IO,
) -> anyhow::Result<String> {
    io.write_prompt(&format!("{DEVICE_NAME_VISIBILITY_HINT}\n"))?;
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

/// Actionable error message returned on non-Unix platforms where terminal echo cannot be disabled safely.
#[cfg(not(unix))]
pub(crate) const NON_UNIX_NO_ECHO_FAIL_MSG: &str =
    "cannot disable terminal echo on this platform; pass the invite key via --stdin instead";

/// Pure-Rust RAII guard disabling terminal echo via trusted absolute `/bin/stty -echo` or
/// `/usr/bin/stty -echo` on Unix and restoring `stty echo` unconditionally on [`Drop`].
///
/// Always fails closed if terminal echo cannot be disabled so secrets are never echoed.
pub struct NoEchoGuard {
    #[cfg(unix)]
    stty_bin: String,
}

impl NoEchoGuard {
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
            anyhow::bail!("{NON_UNIX_NO_ECHO_FAIL_MSG}");
        }
    }

    #[cfg(unix)]
    pub(crate) fn disable_echo_with_bin(stty_bin: &str) -> anyhow::Result<Self> {
        let bin_path = Path::new(stty_bin);
        if !bin_path.is_absolute() || !bin_path.is_file() {
            anyhow::bail!("{UNIX_NO_ECHO_FAIL_MSG}");
        }
        let ok = Command::new(stty_bin)
            .arg("-echo")
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            anyhow::bail!("{UNIX_NO_ECHO_FAIL_MSG}");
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

/// Prompts `prompt` on stderr with terminal echo disabled via [`NoEchoGuard`], reads one line
/// from stdin into a bounded [`Zeroizing`] buffer (`<= MAX_SECRET_LINE_BYTES`) while handling
/// Ctrl-C cleanly so echo is always restored, and returns the trimmed secret.
///
/// Fails closed if terminal echo cannot be disabled (never reads the secret with echo ON)
/// or if the entered line exceeds [`MAX_SECRET_LINE_BYTES`].
pub async fn read_secret_line_no_echo(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    // Fail closed BEFORE printing the interactive prompt if terminal echo cannot be disabled.
    let guard = NoEchoGuard::disable_echo()?;

    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    drop(stderr);

    let (tx, rx) = tokio::sync::oneshot::channel::<io::Result<Zeroizing<String>>>();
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

/// Escapes any control or BiDi characters defensively before writing untrusted metadata to a terminal.
pub fn sanitize_cli_display(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let cp = ch as u32;
        if cp < 0x20
            || cp == 0x7F
            || (0x80..=0x9F).contains(&cp)
            || matches!(
                cp,
                0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C | 0x2028 | 0x2029
            )
            || ch.is_control()
        {
            out.push_str(&format!("\\u{{{:x}}}", cp));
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
}
