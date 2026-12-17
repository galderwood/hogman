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

/// Pure-Rust RAII guard disabling terminal echo via `/bin/stty -echo` on Unix and
/// restoring `stty echo` unconditionally on [`Drop`].
pub struct NoEchoGuard {
    #[cfg(unix)]
    stty_bin: Option<&'static str>,
}

impl NoEchoGuard {
    /// Attempts to disable terminal echo on the inherited TTY stdin.
    pub fn disable_echo() -> Self {
        #[cfg(unix)]
        {
            let stty_bin = resolve_stty_path();
            let disabled = Command::new(stty_bin)
                .arg("-echo")
                .stdin(Stdio::inherit())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            Self {
                stty_bin: disabled.then_some(stty_bin),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for NoEchoGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(stty_bin) = self.stty_bin {
            let _ = Command::new(stty_bin)
                .arg("echo")
                .stdin(Stdio::inherit())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[cfg(unix)]
fn resolve_stty_path() -> &'static str {
    if Path::new("/bin/stty").exists() {
        "/bin/stty"
    } else if Path::new("/usr/bin/stty").exists() {
        "/usr/bin/stty"
    } else {
        "stty"
    }
}

/// Prompts `prompt` on stderr with terminal echo disabled via [`NoEchoGuard`], reads one line
/// from stdin into a [`Zeroizing`] buffer, restores echo, and returns the trimmed secret.
pub fn read_secret_line_no_echo(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt}")?;
    stderr.flush()?;
    drop(stderr);

    let guard = NoEchoGuard::disable_echo();
    let mut line = Zeroizing::new(String::new());
    let read_res = io::stdin().lock().read_line(&mut line);
    drop(guard);
    let _ = writeln!(io::stderr());
    read_res?;
    Ok(Zeroizing::new(line.trim().to_owned()))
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
