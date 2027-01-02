//! Safe cross-platform OS browser launch helpers shared across CLI handoff and TUI flows.
//!
//! Enforces strict `http://` / `https://` scheme validation, rejects ASCII whitespace and
//! control characters, enforces dev-client prod-URL isolation, and uses non-shell argv arrays
//! across macOS (`open -- <url>`), Linux (`xdg-open <url>`), and Windows
//! (`rundll32 url.dll,FileProtocolHandler <url>`).

use std::ffi::OsStr;

/// Returns `true` when the CLI or TUI should try launching a browser automatically.
pub fn should_open_cli_browser(
    open_browser: bool,
    ssh_connection: Option<&OsStr>,
    ssh_tty: Option<&OsStr>,
) -> bool {
    if !open_browser {
        return false;
    }
    let in_ssh =
        ssh_connection.is_some_and(|v| !v.is_empty()) || ssh_tty.is_some_and(|v| !v.is_empty());
    !in_ssh
}

/// Returns the program and argument list used to open `url` in the default macOS browser
/// (`open -- <url>` prevents leading-dash option injection).
pub fn macos_browser_open_command(url: &str) -> (&'static str, [&str; 2]) {
    ("open", ["--", url])
}

/// Returns the program and argument list used to open `url` in the default Linux browser.
pub fn linux_browser_open_command(url: &str) -> (&'static str, [&str; 1]) {
    ("xdg-open", [url])
}

/// Returns the program and argument list used to open `url` in the default Windows browser
/// without invoking `cmd.exe` (so `&state=` query parameters are never split by the shell).
pub fn windows_browser_open_command(url: &str) -> (&'static str, [&str; 2]) {
    ("rundll32", ["url.dll,FileProtocolHandler", url])
}

/// Validates that `url` is a well-formed `http://` or `https://` URL without control/whitespace
/// bytes and passes dev-client prod-URL isolation guards.
pub fn validate_browser_open_url(url: &str) -> std::io::Result<()> {
    if !(url.starts_with("https://") || url.starts_with("http://"))
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to launch browser for non-HTTP(S) or malformed URL",
        ));
    }
    crate::dev_guard::reject_prod_url_str_in_dev_client("browser", url)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err.to_string()))?;
    Ok(())
}

/// Maps an OS browser launcher exit status to an `io::Result`.
pub fn check_browser_launcher_status(status: std::process::ExitStatus) -> std::io::Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "OS browser launcher exited with status {status}"
        )))
    }
}

/// Launches the OS default browser for an `http://` or `https://` URL without blocking the
/// caller, spawning and reaping the child process on a background thread across macOS
/// (`open -- <url>`), Linux (`xdg-open <url>`), and Windows
/// (`rundll32 url.dll,FileProtocolHandler <url>`).
pub fn open_url_in_browser_nonblocking(url: &str) -> std::io::Result<()> {
    validate_browser_open_url(url)?;

    let mut cmd = {
        #[cfg(target_os = "macos")]
        {
            let (program, args) = macos_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let (program, args) = linux_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(windows)]
        {
            let (program, args) = windows_browser_open_command(url);
            let mut c = std::process::Command::new(program);
            c.args(args);
            c
        }
        #[cfg(not(any(unix, windows)))]
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "automatic browser launch is unsupported on this platform",
            ));
        }
    };

    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;

    let _ = std::thread::Builder::new()
        .name("hogman-browser-reap".to_owned())
        .spawn(move || {
            let _ = child.wait();
        });

    Ok(())
}

/// Launches the OS default browser for the CLI `/cli` sign-up handoff.
///
/// On macOS (`open -- <url>`) and Windows (`rundll32 url.dll,FileProtocolHandler <url>`),
/// waits for the launcher's exit status so a non-zero exit immediately falls back to the
/// manual paste prompt instead of waiting out the loopback timeout. On Linux/other Unix,
/// spawns `xdg-open <url>` non-blocking with a background reaper because `xdg-open` may stay
/// alive for the lifetime of the browser process.
pub fn open_url_in_browser(url: &str) -> std::io::Result<()> {
    validate_browser_open_url(url)?;

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        open_url_in_browser_nonblocking(url)
    }

    #[cfg(any(target_os = "macos", windows))]
    {
        let mut cmd = {
            #[cfg(target_os = "macos")]
            {
                let (program, args) = macos_browser_open_command(url);
                let mut c = std::process::Command::new(program);
                c.args(args);
                c
            }
            #[cfg(windows)]
            {
                let (program, args) = windows_browser_open_command(url);
                let mut c = std::process::Command::new(program);
                c.args(args);
                c
            }
        };

        let status = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;

        check_browser_launcher_status(status)
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "automatic browser launch is unsupported on this platform",
        ))
    }
}
