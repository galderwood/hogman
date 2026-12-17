//! Pure-Rust (`#![forbid(unsafe_code)]`) terminal input/display helpers:
//! - OS hostname discovery sanitized for `DirectorySnapshot` `device_name`
//! - RAII `/bin/stty -echo` guard for no-echo interactive invite key prompts
//! - Defensive display sanitization for terminal output.

use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use hogman_dag::{MAX_DIRECTORY_DISPLAY_LEN, validate_directory_display_str};

/// Discovers this machine's hostname using pure-Rust safe fallbacks (`HOSTNAME` / `COMPUTERNAME`
/// env var -> `/etc/hostname` -> `hostname` command -> `"device"`), sanitizing and validating
/// against [`validate_directory_display_str`].
pub fn default_device_name() -> String {
    let raw = read_hostname_candidate();
    sanitize_default_device_name(raw.as_deref())
}

pub(crate) fn sanitize_default_device_name(raw: Option<&str>) -> String {
    let Some(candidate) = raw else {
        return "device".to_owned();
    };
    let trimmed = candidate
        .lines()
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return "device".to_owned();
    }
    let truncated: String = trimmed
        .chars()
        .filter(|ch| {
            let cp = *ch as u32;
            cp >= 0x20
                && cp != 0x7F
                && !(0x80..=0x9F).contains(&cp)
                && !matches!(
                    cp,
                    0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C | 0x2028 | 0x2029
                )
                && !ch.is_control()
        })
        .take(MAX_DIRECTORY_DISPLAY_LEN)
        .collect();
    let final_str = truncated.trim().to_owned();
    if !final_str.is_empty() && validate_directory_display_str("device_name", &final_str).is_ok() {
        final_str
    } else {
        "device".to_owned()
    }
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

/// Prompts `prompt` on stderr with terminal echo disabled via [`NoEchoGuard`], reads one line
/// from stdin into a [`Zeroizing`] buffer while handling Ctrl-C cleanly so echo is always
/// restored, and returns the trimmed secret.
///
/// Fails closed if terminal echo cannot be disabled (never reads the secret with echo ON).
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
            let mut line = Zeroizing::new(String::new());
            let res = io::stdin()
                .lock()
                .read_line(&mut line)
                .map(|_| Zeroizing::new(line.trim().to_owned()));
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
